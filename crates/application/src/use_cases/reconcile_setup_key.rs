//! `NetbirdSetupKey`: a setup key and the targets its value is written to
//! (D10). NetBird shows the value once, at creation: a target that lost it
//! (D26), a `rotate-secret` nonce or a change only a new key can carry
//! (with `allow-disruptive-update`) issues a new key, written to every
//! target before the old one is deleted. Each pass checks the targets
//! still hold this key (prefix, D27).

use std::collections::BTreeMap;

use api::ANNOTATIONS;
use api::common::SecretTarget;
use api::setup_key::{DEFAULT_KEY, NetbirdSetupKey, SetupKeyType as SpecType};
use domain::allow_list;
use domain::error::ReasonCode;
use domain::model::{Kind, Object, SetupKey, SetupKeyType, matches_prefix, setup_key_changes};
use domain::{Failure, RemoteWrite};
use weebo_kit_application::emit;

use super::admission::check_setup_key;
use super::{
    Env, Groups, Outcome, Reconcile, cluster_failure, delete, enforce, instance_ready, invalid,
    name_of, namespace_of, recorded_id,
};
use crate::ports::{SecretOwner, SecretStore};

const KIND: Kind = Kind::SetupKey;

fn target_failed(why: impl std::fmt::Display) -> Failure {
    Failure::new(ReasonCode::SecretTargetFailed, why.to_string())
}

/// The owner its values are recorded under.
pub fn owner(cr: &NetbirdSetupKey) -> SecretOwner<'_> {
    SecretOwner::namespaced(
        <NetbirdSetupKey as Reconcile>::KIND,
        namespace_of(&cr.metadata),
        name_of(&cr.metadata),
    )
}

/// The targets with the key each holds the value under.
pub fn targets(cr: &NetbirdSetupKey, store: &dyn SecretStore) -> Vec<(SecretTarget, String)> {
    if cr.spec.secret_targets.is_empty() {
        return emit::targets(&[], name_of(&cr.metadata), store)
            .into_iter()
            .map(|t| (t, DEFAULT_KEY.to_string()))
            .collect();
    }
    cr.spec
        .secret_targets
        .iter()
        .map(|t| (t.target.clone(), t.key.clone()))
        .collect()
}

fn desired(cr: &NetbirdSetupKey, auto_groups: Vec<String>) -> SetupKey {
    let s = &cr.spec;
    SetupKey {
        name: cr.remote_name(),
        key_type: match s.key_type {
            SpecType::Reusable => SetupKeyType::Reusable,
            SpecType::OneOff => SetupKeyType::OneOff,
        },
        expires_in: Some(s.expires_in),
        never_expires: s.expires_in == 0,
        usage_limit: s.usage_limit,
        ephemeral: s.ephemeral,
        allow_extra_dns_labels: s.allow_extra_dns_labels,
        auto_groups,
        revoked: s.revoked,
        prefix: None,
        state: None,
    }
}

/// The keys a cut-short rotation has yet to delete.
fn retired(cr: &NetbirdSetupKey) -> Vec<String> {
    cr.status
        .as_ref()
        .map(|s| s.retired_key_ids.clone())
        .unwrap_or_default()
}

/// The targets a value may have been written to (`writtenTargets`).
fn written(cr: &NetbirdSetupKey) -> Vec<SecretTarget> {
    cr.status
        .as_ref()
        .map(|s| s.written_targets.clone())
        .unwrap_or_default()
}

/// `retiredKeyIds` as a status field: `null` drops it.
fn retired_field(retired: &[String]) -> serde_json::Value {
    if retired.is_empty() {
        serde_json::Value::Null
    } else {
        retired.into()
    }
}

/// Records the current key and the keys left to delete at once, not with
/// the reconcile's final status: a pass cut short (the pod killed) still
/// knows every live key.
async fn record_keys(env: &Env<'_>, id: Option<&str>, retired: &[String]) -> Result<(), Failure> {
    env.status
        .record(serde_json::json!({
            "remoteId": id,
            "instance": env.instance,
            "retiredKeyIds": retired_field(retired),
        }))
        .await
        .map_err(cluster_failure)
}

/// Deletes the value from the targets `writtenTargets` records but the spec
/// no longer lists, then records the current ones — before any write, so
/// every target that may hold a value is on record for the finalizer.
/// Deleted rather than rotated away: the store only deletes this CR's own
/// value, and the targets kept don't get a new key for it.
// shortcut: a target re-spelled (its namespace set to the CR's own) counts
// as dropped: its value is deleted, then re-issued (D26); compare normalized
// targets if that shows up.
async fn prune(
    cr: &NetbirdSetupKey,
    env: &Env<'_>,
    store: &dyn SecretStore,
    targets: &[(SecretTarget, String)],
) -> Result<(), Failure> {
    let current: Vec<&SecretTarget> = targets.iter().map(|(t, _)| t).collect();
    let recorded = written(cr);
    if recorded.iter().eq(current.iter().copied()) {
        return Ok(());
    }
    let owner = owner(cr);
    for gone in recorded.iter().filter(|t| !current.contains(t)) {
        store
            .delete(gone, &owner)
            .await
            .map_err(|e| target_failed(format!("dropped secret target {:?}: {e}", gone.name)))?;
    }
    env.status
        .record(serde_json::json!({ "writtenTargets": current }))
        .await
        .map_err(cluster_failure)
}

/// Issues a new key, records it, writes it to every target, then deletes
/// `retired`. A write failing once some targets hold the new key records
/// it with the keys left to delete (`retiredKeyIds`): the next pass
/// [`resume`]s (D10). When no target took it, it is [`undo`]ne.
async fn issue(
    cr: &NetbirdSetupKey,
    env: &Env<'_>,
    store: &dyn SecretStore,
    targets: &[(SecretTarget, String)],
    desired: &SetupKey,
    retired: Vec<String>,
    why: Option<String>,
) -> Outcome {
    let created = match env
        .gateway
        .create(&KIND, &Object::SetupKey(desired.clone()))
        .await
    {
        Ok(c) => c,
        Err(e) => return Outcome::failed(e),
    };
    if let Err(f) = record_keys(env, Some(&created.id), &retired).await {
        return undo(cr, env, &created.id, f).await;
    }
    let expiry = |o: Outcome| {
        o.field("keyExpiresIn", cr.spec.expires_in)
            .field("lastRotation", ANNOTATIONS.rotate_nonce(&cr.metadata))
            .wrote(Some(RemoteWrite::Created))
    };
    let Some(value) = created.secret.clone() else {
        let failure = Failure::new(ReasonCode::RemoteError, "NetBird returned no key value");
        return undo(cr, env, &created.id, failure).await;
    };
    let owner = owner(cr);
    for (i, (target, key)) in targets.iter().enumerate() {
        let data = BTreeMap::from([(key.clone(), value.clone())]);
        if let Err(e) = store.write(target, &owner, &data).await {
            let failure = target_failed(format!("secret target {:?}: {e}", target.name));
            if i == 0 {
                return undo(cr, env, &created.id, failure).await;
            }
            return expiry(Outcome::failed(failure).field_id(created.id.clone()))
                .field("retiredKeyIds", retired);
        }
    }
    let name = &desired.name;
    let outcome = Outcome::synced(
        Some(created.id.clone()),
        format!("setup key {name:?} issued"),
    );
    let outcome = match why {
        Some(why) => outcome.event(ReasonCode::SetupKeyRotated, format!("new setup key: {why}")),
        None => outcome,
    };
    expiry(delete_retired(env, outcome, &created.id, retired).await)
}

/// No target took the new key `id`: it is deleted at once and the status
/// put back as the CR had it, so a pass that keeps failing (Vault down, a
/// target of another owner) never piles up live keys; a rotation is
/// retried as a whole. A key it can't delete stays among the retired ones.
// shortcut: while NetBird refuses deletes too, a re-issue that keeps
// failing still adds one retired key per pass; bounded by that outage.
async fn undo(cr: &NetbirdSetupKey, env: &Env<'_>, id: &str, failure: Failure) -> Outcome {
    let previous = recorded_id(cr.status.as_ref());
    let mut retired = retired(cr);
    if delete(env.gateway, &KIND, id).await.is_err() {
        retired.push(id.to_string());
    }
    // A failed record is left to the final status, which carries the same.
    record_keys(env, previous, &retired).await.ok();
    let outcome = Outcome::failed(failure)
        .field("retiredKeyIds", retired_field(&retired))
        .wrote(Some(RemoteWrite::Created));
    match previous {
        Some(p) => outcome.field_id(p.to_string()),
        None => outcome.field("remoteId", serde_json::Value::Null),
    }
}

/// Deletes the `retired` keys; those it could not delete stay recorded and
/// turn `outcome` into a failure.
async fn delete_retired(
    env: &Env<'_>,
    outcome: Outcome,
    id: &str,
    retired: Vec<String>,
) -> Outcome {
    let mut left = Vec::new();
    let mut failure = None;
    for old in retired {
        if let Err(f) = delete(env.gateway, &KIND, &old).await {
            failure.get_or_insert(f);
            left.push(old);
        }
    }
    match failure {
        None => outcome.field("retiredKeyIds", serde_json::Value::Null),
        Some(f) => Outcome {
            ready: Err(f),
            ..outcome
        }
        .field_id(id.to_string())
        .field("retiredKeyIds", left),
    }
}

/// Finishes a rotation a failure cut short: the value of the key `id` is
/// read back from a target holding it and written to the others, then the
/// retired keys are deleted. When no target holds it, a new key is issued.
async fn resume(
    cr: &NetbirdSetupKey,
    env: &Env<'_>,
    store: &dyn SecretStore,
    targets: &[(SecretTarget, String)],
    desired: &SetupKey,
    (id, prefix): (&str, Option<&str>),
) -> Outcome {
    let owner = owner(cr);
    let mut held = Vec::with_capacity(targets.len());
    for (target, key) in targets {
        match store.read(target, &owner).await {
            Ok(data) => held.push(data.and_then(|mut d| d.remove(key))),
            Err(e) => return Outcome::failed(target_failed(e)).field_id(id.to_string()),
        }
    }
    let value = prefix.and_then(|p| held.iter().flatten().find(|v| matches_prefix(v, p)));
    let Some(value) = value.cloned() else {
        let mut retired = retired(cr);
        retired.push(id.to_string());
        let why = "a rotation was cut short".to_string();
        return issue(cr, env, store, targets, desired, retired, Some(why)).await;
    };
    for ((target, key), held) in targets.iter().zip(&held) {
        if held.as_deref() == Some(value.as_str()) {
            continue;
        }
        let data = BTreeMap::from([(key.clone(), value.clone())]);
        if let Err(e) = store.write(target, &owner, &data).await {
            let failure = target_failed(format!("secret target {:?}: {e}", target.name));
            return Outcome::failed(failure).field_id(id.to_string());
        }
    }
    let name = &desired.name;
    let outcome = Outcome::synced(Some(id.to_string()), format!("setup key {name:?} issued"));
    delete_retired(env, outcome, id, retired(cr)).await
}

/// D27: every target still holds a value starting with the key's
/// prefix. `Ok(false)` when one lost it (D26).
async fn targets_hold(
    cr: &NetbirdSetupKey,
    store: &dyn SecretStore,
    targets: &[(SecretTarget, String)],
    prefix: Option<&str>,
) -> Result<bool, Failure> {
    let owner = owner(cr);
    for (target, key) in targets {
        let held = store.read(target, &owner).await.map_err(target_failed)?;
        let Some(value) = held.as_ref().and_then(|m| m.get(key)) else {
            return Ok(false);
        };
        if let Some(prefix) = prefix
            && !matches_prefix(value, prefix)
        {
            return Err(Failure::new(
                ReasonCode::SetupKeyValueMismatch,
                format!(
                    "secret target {:?} holds another key than {prefix}: annotate rotate-secret to issue a new one",
                    target.name
                ),
            ));
        }
    }
    Ok(true)
}

#[async_trait::async_trait]
impl Reconcile for NetbirdSetupKey {
    const KIND: &'static str = "NetbirdSetupKey";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let prepared = async {
            check_setup_key(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let namespace = namespace_of(&self.metadata);
            enforce(
                env.policies,
                Some(env.cluster),
                Some(env.instance),
                namespace,
                allow_list::Kind::SetupKey,
                (&self.spec.auto_groups, &[]),
            )
            .await?;
            let auto_groups = Groups::new(env).ids(&self.spec.auto_groups).await?;
            let store = env
                .stores
                .store_for(env.instance)
                .await
                .map_err(target_failed)?;
            let targets = targets(self, store.as_ref());
            let owner = owner(self);
            for (t, _) in &targets {
                emit::check_target(t, &owner).map_err(|e| invalid(e.to_string()))?;
            }
            let remote = match recorded_id(self.status.as_ref()) {
                Some(id) => match env.gateway.read(&KIND, id).await? {
                    Some(Object::SetupKey(k)) => Some((id.to_string(), k)),
                    _ => None,
                },
                None => None,
            };
            Ok::<_, Failure>((desired(self, auto_groups), store, targets, remote))
        }
        .await;
        let (desired, store, targets, remote) = match prepared {
            Ok(p) => p,
            Err(f) => return Outcome::failed(f),
        };
        if let Err(f) = prune(self, env, store.as_ref(), &targets).await {
            return Outcome::failed(f);
        }
        let Some((id, remote)) = remote else {
            let mut retired = retired(self);
            // A recorded key read as gone is retired too: deleting it is a
            // no-op if it is, and kills it if a misrouting proxy answered 404.
            if let Some(gone) = recorded_id(self.status.as_ref())
                && !retired.iter().any(|r| r == gone)
            {
                retired.push(gone.to_string());
            }
            return issue(self, env, store.as_ref(), &targets, &desired, retired, None).await;
        };
        if !retired(self).is_empty() {
            let key = (id.as_str(), remote.prefix.as_deref());
            return resume(self, env, store.as_ref(), &targets, &desired, key).await;
        }
        let status = self.status.as_ref();
        let changes = setup_key_changes(&desired, &remote, status.and_then(|s| s.key_expires_in));
        if !changes.recreate.is_empty() {
            let fields = changes.recreate.fields().join(", ");
            if !ANNOTATIONS.allows_disruptive_update(&self.metadata) {
                return Outcome::failed(Failure::new(
                    ReasonCode::DisruptiveUpdateRefused,
                    format!(
                        "changing {fields} needs a new setup key: annotate allow-disruptive-update"
                    ),
                ));
            }
            let why = format!("{fields} changed");
            return issue(
                self,
                env,
                store.as_ref(),
                &targets,
                &desired,
                vec![id],
                Some(why),
            )
            .await;
        }
        let nonce = ANNOTATIONS.rotate_nonce(&self.metadata);
        if emit::rotation_requested(&nonce, &status.and_then(|s| s.last_rotation.clone())) {
            let why = "rotate-secret requested".to_string();
            return issue(
                self,
                env,
                store.as_ref(),
                &targets,
                &desired,
                vec![id],
                Some(why),
            )
            .await;
        }
        // A revoked key's value is useless: no target is re-issued.
        if !desired.revoked {
            match targets_hold(self, store.as_ref(), &targets, remote.prefix.as_deref()).await {
                Ok(true) => {}
                Ok(false) => {
                    let why = "a secret target lost the value".to_string();
                    return issue(
                        self,
                        env,
                        store.as_ref(),
                        &targets,
                        &desired,
                        vec![id],
                        Some(why),
                    )
                    .await;
                }
                Err(f) => return Outcome::failed(f).field_id(id),
            }
        }
        if !changes.update.is_empty()
            && let Err(e) = env
                .gateway
                .update(&KIND, &id, &Object::SetupKey(desired.clone()))
                .await
        {
            return Outcome::failed(e).field_id(id);
        }
        let message = if changes.update.is_empty() {
            "in sync"
        } else {
            "synced"
        };
        let outcome = Outcome::synced(Some(id), format!("setup key {:?} {message}", desired.name))
            .corrected(changes.update);
        // Expiring or spending its uses is the spec at work, not a fault:
        // `Ready` stays `True` and an advisory tells the key is dead.
        match remote.state.as_deref() {
            Some(state @ ("expired" | "overused")) if !desired.revoked => outcome.advisory(
                ReasonCode::SetupKeyUnusable,
                format!(
                    "setup key {:?} is {state}: annotate rotate-secret to issue a new one",
                    desired.name
                ),
            ),
            _ => outcome,
        }
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        // Retired keys go even when orphaned: a rotation cut short left them
        // live, and nothing would record them once the CR is gone.
        for old in retired(self) {
            delete(env.gateway, &KIND, &old).await?;
        }
        if self.spec.deletion_policy == api::common::DeletionPolicy::Orphan {
            return Ok(None);
        }
        let store = env
            .stores
            .store_for(env.instance)
            .await
            .map_err(target_failed)?;
        let mut targets: Vec<SecretTarget> = targets(self, store.as_ref())
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        for t in written(self) {
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        emit::delete_all(&targets, &owner(self), store.as_ref())
            .await
            .map_err(target_failed)?;
        let Some(id) = recorded_id(self.status.as_ref()) else {
            return Ok(None);
        };
        Ok(delete(env.gateway, &KIND, id)
            .await?
            .then(|| format!("setup key {id} deleted")))
    }
}

impl Outcome {
    /// Keeps the recorded `remoteId` on a failure.
    fn field_id(mut self, id: String) -> Self {
        self.remote_id = Some(id);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::RemoteGateway;
    use crate::test_support::{World, setup_key};

    const OWNER: &str = "NetbirdSetupKey/vpn/ci";

    /// A reconcile, its status written back as the controller does: the
    /// fields recorded during the pass, then the final ones.
    async fn settle(world: &World, cr: &mut NetbirdSetupKey) -> Outcome {
        let outcome = cr.reconcile(&world.env()).await;
        let mut status = serde_json::to_value(cr.status.clone().unwrap_or_default()).unwrap();
        let mut last = outcome.status.clone();
        if let Some(id) = &outcome.remote_id {
            last.insert("remoteId".into(), id.clone().into());
        }
        let recorded = std::mem::take(&mut *world.status.0.lock().unwrap());
        for fields in recorded.into_iter().chain([last.into()]) {
            for (k, v) in fields.as_object().unwrap() {
                if v.is_null() {
                    status.as_object_mut().unwrap().remove(k);
                } else {
                    status[k] = v.clone();
                }
            }
        }
        cr.status = Some(serde_json::from_value(status).unwrap());
        outcome
    }

    async fn key_ids(world: &World) -> Vec<String> {
        world.gateway.ids(&KIND).await.unwrap()
    }

    fn two_targets() -> serde_json::Value {
        serde_json::json!({"secretTargets": [{"name": "a"}, {"name": "b"}]})
    }

    fn rotate(cr: &mut NetbirdSetupKey, nonce: &str) {
        cr.metadata.annotations = Some(BTreeMap::from([(
            ANNOTATIONS.key("rotate-secret"),
            nonce.into(),
        )]));
    }

    #[tokio::test]
    async fn a_failed_delete_of_the_old_key_is_retried() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let old = settle(&world, &mut cr).await.remote_id.unwrap();
        rotate(&mut cr, "1");
        world.gateway.fail_deletes(true);
        let outcome = settle(&world, &mut cr).await;
        assert!(outcome.ready.is_err());
        let new = outcome.remote_id.clone().unwrap();
        assert_ne!(new, old, "the new key is recorded");
        assert_eq!(
            cr.status.as_ref().unwrap().retired_key_ids,
            std::slice::from_ref(&old)
        );
        assert!(world.gateway.object(&old).is_some());

        world.gateway.fail_deletes(false);
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_eq!(outcome.remote_id.as_deref(), Some(new.as_str()));
        assert!(world.gateway.object(&old).is_none(), "old key deleted");
        assert!(cr.status.as_ref().unwrap().retired_key_ids.is_empty());
        // Same nonce, nothing pending: in sync.
        world.gateway.clear_writes();
        assert!(settle(&world, &mut cr).await.write.is_none());
    }

    #[tokio::test]
    async fn a_key_no_target_took_is_deleted_at_once() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let old = settle(&world, &mut cr).await.remote_id.unwrap();
        rotate(&mut cr, "1");
        world.store.fail_writes(true);
        world.status.0.lock().unwrap().clear();
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::SecretTargetFailed);
        // Recorded before the write, then put back once deleted.
        let recorded = world.status.0.lock().unwrap().clone();
        let cut = recorded[0]["remoteId"].as_str().unwrap().to_string();
        assert_ne!(cut, old);
        assert_eq!(recorded[0]["retiredKeyIds"], serde_json::json!([old]));
        assert_eq!(recorded[1]["remoteId"], serde_json::json!(old));
        assert!(recorded[1]["retiredKeyIds"].is_null());
        assert_eq!(outcome.remote_id.as_deref(), Some(old.as_str()));
        assert!(world.gateway.object(&cut).is_none());

        // Failing pass after pass leaves no extra live key.
        world.status.0.lock().unwrap().clear();
        for _ in 0..3 {
            settle(&world, &mut cr).await;
        }
        assert_eq!(key_ids(&world).await, std::slice::from_ref(&old));
        assert!(cr.status.as_ref().unwrap().retired_key_ids.is_empty());

        // The rotation is retried as a whole.
        world.store.fail_writes(false);
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let id = outcome.remote_id.unwrap();
        assert_eq!(key_ids(&world).await, std::slice::from_ref(&id));
        let value = world.store.get("vpn/ci").unwrap()[DEFAULT_KEY].clone();
        assert_eq!(
            world.gateway.key_value(&id).as_deref(),
            Some(value.as_str())
        );
    }

    #[tokio::test]
    async fn a_rotation_some_targets_took_is_resumed() {
        let world = World::default();
        let mut cr = setup_key("ci", two_targets());
        let old = settle(&world, &mut cr).await.remote_id.unwrap();
        let other = BTreeMap::from([(DEFAULT_KEY.to_string(), "x".to_string())]);
        world.store.insert_foreign("vpn/b", "Other/vpn/b", other);
        rotate(&mut cr, "1");
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.reason(), ReasonCode::SecretTargetFailed);
        let new = outcome.remote_id.unwrap();
        assert_ne!(new, old);
        assert_eq!(
            cr.status.as_ref().unwrap().retired_key_ids,
            std::slice::from_ref(&old)
        );

        world.store.remove("vpn/b");
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_eq!(outcome.remote_id.as_deref(), Some(new.as_str()));
        assert_eq!(key_ids(&world).await, std::slice::from_ref(&new));
        let value = world.gateway.key_value(&new).unwrap();
        assert_eq!(world.store.get("vpn/b").unwrap()[DEFAULT_KEY], value);
    }

    #[tokio::test]
    async fn a_deny_on_a_netbird_name_holds_for_the_group_cr() {
        use api::namespace_policy::{Effect, NamespaceRule, NamespacedKind};
        let world = World::default();
        world
            .cluster
            .add_named_group("admins", "weebo_admin", "g-admin");
        world.cluster.add_group("devs", "g-devs");
        let rule = |groups: Option<&str>, effect| NamespaceRule {
            namespaces: vec!["*".into()],
            allowed_kinds: vec![NamespacedKind::NetbirdSetupKey],
            allowed_groups: groups.map(|g| vec![g.to_string()]),
            allowed_peers: None,
            effect,
        };
        world.cluster.set_policies(vec![vec![
            rule(None, Effect::Allow),
            rule(Some("weebo_admin"), Effect::Deny),
        ]]);
        let admins = setup_key(
            "ci",
            serde_json::json!({"autoGroups": [{"name": "admins"}]}),
        );
        let outcome = admins.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::GroupNotAllowed);
        assert!(key_ids(&world).await.is_empty(), "no key issued");
        // Another group still passes.
        let devs = setup_key("ci", serde_json::json!({"autoGroups": [{"name": "devs"}]}));
        let outcome = devs.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
    }

    #[tokio::test]
    async fn an_orphaned_key_still_deletes_its_retired_keys() {
        let world = World::default();
        let mut cr = setup_key("ci", two_targets());
        let old = settle(&world, &mut cr).await.remote_id.unwrap();
        let other = BTreeMap::from([(DEFAULT_KEY.to_string(), "x".to_string())]);
        world.store.insert_foreign("vpn/b", "Other/vpn/b", other);
        rotate(&mut cr, "1");
        let new = settle(&world, &mut cr).await.remote_id.unwrap();
        cr.spec.deletion_policy = api::common::DeletionPolicy::Orphan;
        cr.cleanup(&world.env()).await.unwrap();
        assert!(world.gateway.object(&old).is_none(), "retired key deleted");
        assert!(world.gateway.object(&new).is_some(), "current key orphaned");
    }

    #[tokio::test]
    async fn a_dropped_target_loses_the_value() {
        let world = World::default();
        let mut cr = setup_key("ci", two_targets());
        settle(&world, &mut cr).await;
        assert_eq!(cr.status.as_ref().unwrap().written_targets.len(), 2);
        cr.spec.secret_targets.pop();
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert!(world.store.get("vpn/b").is_none());
        assert!(world.store.get("vpn/a").is_some());
        assert_eq!(cr.status.as_ref().unwrap().written_targets.len(), 1);

        // Dropped, then the CR deleted before a pass: the finalizer reaches it.
        cr.spec = setup_key("ci", two_targets()).spec;
        settle(&world, &mut cr).await;
        cr.spec.secret_targets.remove(0);
        cr.cleanup(&world.env()).await.unwrap();
        assert!(world.store.get("vpn/a").is_none());
        assert!(world.store.get("vpn/b").is_none());
    }

    #[tokio::test]
    async fn a_key_read_as_gone_is_deleted_anyway() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let id = settle(&world, &mut cr).await.remote_id.unwrap();
        let key = world.gateway.object(&id).unwrap();
        // Live, but read as 404 (a misrouting proxy): stored under another kind.
        let hidden = world.gateway.seed(Kind::Group, key);
        cr.status.as_mut().unwrap().remote_id = Some(hidden.clone());
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert!(world.gateway.object(&hidden).is_none());
    }

    #[tokio::test]
    async fn an_expired_key_is_ready_with_an_advisory() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let id = settle(&world, &mut cr).await.remote_id.unwrap();
        world.gateway.edit(&id, |o| {
            if let Object::SetupKey(k) = o {
                k.state = Some("expired".into());
            }
        });
        let outcome = settle(&world, &mut cr).await;
        assert!(outcome.ready.is_ok());
        assert_eq!(outcome.advisories[0].reason, ReasonCode::SetupKeyUnusable);
        assert!(outcome.write.is_none());
    }

    #[tokio::test]
    async fn issues_writes_and_stays_in_sync() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({"expiresIn": 0}));
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let id = outcome.remote_id.clone().unwrap();
        let value = world.store.get("vpn/ci").unwrap()[DEFAULT_KEY].clone();
        assert_eq!(
            world.gateway.key_value(&id).as_deref(),
            Some(value.as_str())
        );
        assert_eq!(world.store.owner_of("vpn/ci").as_deref(), Some(OWNER));
        world.gateway.clear_writes();
        let outcome = settle(&world, &mut cr).await;
        assert!(outcome.write.is_none(), "{:?}", world.gateway.writes());
    }

    #[tokio::test]
    async fn a_lost_value_and_a_nonce_issue_a_new_key() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let first = settle(&world, &mut cr).await.remote_id.unwrap();
        world.store.remove("vpn/ci");
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.events[0].0, ReasonCode::SetupKeyRotated);
        let second = outcome.remote_id.unwrap();
        assert_ne!(first, second);
        assert!(world.gateway.object(&first).is_none());

        cr.metadata.annotations = Some(BTreeMap::from([(
            ANNOTATIONS.key("rotate-secret"),
            "1".into(),
        )]));
        let third = settle(&world, &mut cr).await.remote_id.unwrap();
        assert_ne!(second, third);
        // Same nonce: no new rotation.
        assert_eq!(settle(&world, &mut cr).await.remote_id.unwrap(), third);
    }

    #[tokio::test]
    async fn a_swapped_value_is_reported_not_rotated() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let id = settle(&world, &mut cr).await.remote_id.unwrap();
        world.store.insert_foreign(
            "vpn/ci",
            OWNER,
            BTreeMap::from([(DEFAULT_KEY.to_string(), "ZZZZZ-other".to_string())]),
        );
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.reason(), ReasonCode::SetupKeyValueMismatch);
        assert_eq!(outcome.remote_id.as_deref(), Some(id.as_str()));
    }

    #[tokio::test]
    async fn disruptive_changes_need_the_annotation() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let first = settle(&world, &mut cr).await.remote_id.unwrap();
        cr.spec.ephemeral = true;
        assert_eq!(
            settle(&world, &mut cr).await.reason(),
            ReasonCode::DisruptiveUpdateRefused
        );
        cr.metadata.annotations = Some(BTreeMap::from([(
            ANNOTATIONS.key("allow-disruptive-update"),
            "true".into(),
        )]));
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_ne!(outcome.remote_id.unwrap(), first);
        // Groups update in place.
        world.cluster.add_group("ci", "g-ci");
        cr.spec.auto_groups = vec![api::common::GroupRef::named("ci")];
        world.gateway.clear_writes();
        let outcome = settle(&world, &mut cr).await;
        assert_eq!(outcome.drift.fields(), ["autoGroups"]);
    }

    #[tokio::test]
    async fn cleanup_deletes_a_pending_retired_key_too() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let old = settle(&world, &mut cr).await.remote_id.unwrap();
        rotate(&mut cr, "1");
        world.gateway.fail_deletes(true);
        let new = settle(&world, &mut cr).await.remote_id.unwrap();
        world.gateway.fail_deletes(false);
        assert!(cr.cleanup(&world.env()).await.unwrap().is_some());
        assert!(world.gateway.object(&old).is_none());
        assert!(world.gateway.object(&new).is_none());
    }

    #[tokio::test]
    async fn cleanup_deletes_the_targets_and_the_key() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let id = settle(&world, &mut cr).await.remote_id.unwrap();
        assert!(cr.cleanup(&world.env()).await.unwrap().is_some());
        assert!(world.store.get("vpn/ci").is_none());
        assert!(world.gateway.object(&id).is_none());
    }
}
