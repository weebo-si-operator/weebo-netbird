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
    Env, Groups, Outcome, Reconcile, delete, enforce, instance_ready, invalid, name_of,
    namespace_of, policy_names, recorded_id,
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
    }
}

/// Issues a new key, writes it to every target, then deletes `old`.
async fn issue(
    cr: &NetbirdSetupKey,
    env: &Env<'_>,
    store: &dyn SecretStore,
    targets: &[(SecretTarget, String)],
    desired: &SetupKey,
    old: Option<&str>,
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
    let Some(value) = created.secret else {
        return Outcome::failed(Failure::new(
            ReasonCode::RemoteError,
            "NetBird returned no key value",
        ));
    };
    let owner = owner(cr);
    let expiry = |o: Outcome| {
        o.field("keyExpiresIn", cr.spec.expires_in)
            .field("lastRotation", ANNOTATIONS.rotate_nonce(&cr.metadata))
    };
    for (target, key) in targets {
        let data = BTreeMap::from([(key.clone(), value.clone())]);
        if let Err(e) = store.write(target, &owner, &data).await {
            // shortcut: the targets already written hold the new key and the
            // failed one the old: the next pass reads SetupKeyValueMismatch
            // until `rotate-secret`; retry the writes instead if it shows up.
            let mut failed = Outcome::failed(target_failed(format!(
                "secret target {:?}: {e}",
                target.name
            )));
            failed.remote_id = Some(created.id);
            return expiry(failed).wrote(Some(RemoteWrite::Created));
        }
    }
    if let Some(old) = old
        && let Err(f) = delete(env.gateway, &KIND, old).await
    {
        return expiry(Outcome::failed(f)).wrote(Some(RemoteWrite::Created));
    }
    let name = &desired.name;
    let outcome = Outcome::synced(Some(created.id), format!("setup key {name:?} issued"))
        .wrote(Some(RemoteWrite::Created));
    let outcome = match why {
        Some(why) => outcome.event(ReasonCode::SetupKeyRotated, format!("new setup key: {why}")),
        None => outcome,
    };
    expiry(outcome)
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
            let groups = policy_names(&self.spec.auto_groups);
            enforce(
                env.policies,
                Some(env.instance),
                namespace,
                allow_list::Kind::SetupKey,
                &groups,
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
        let Some((id, remote)) = remote else {
            return issue(self, env, store.as_ref(), &targets, &desired, None, None).await;
        };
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
                Some(&id),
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
                Some(&id),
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
                        Some(&id),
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
        Outcome::synced(Some(id), format!("setup key {:?} {message}", desired.name))
            .corrected(changes.update)
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        if self.spec.deletion_policy == api::common::DeletionPolicy::Orphan {
            return Ok(None);
        }
        let store = env
            .stores
            .store_for(env.instance)
            .await
            .map_err(target_failed)?;
        let targets: Vec<SecretTarget> = targets(self, store.as_ref())
            .into_iter()
            .map(|(t, _)| t)
            .collect();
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
    use crate::test_support::{World, setup_key};

    const OWNER: &str = "NetbirdSetupKey/vpn/ci";

    async fn settle(world: &World, cr: &mut NetbirdSetupKey) -> Outcome {
        let outcome = cr.reconcile(&world.env()).await;
        let status = cr.status.get_or_insert_with(Default::default);
        if outcome.remote_id.is_some() {
            status.remote_id.clone_from(&outcome.remote_id);
        }
        if let Some(v) = outcome.status.get("keyExpiresIn").and_then(|v| v.as_u64()) {
            status.key_expires_in = Some(v);
        }
        if let Some(v) = outcome.status.get("lastRotation") {
            status.last_rotation = v.as_str().map(String::from);
        }
        outcome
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
    async fn cleanup_deletes_the_targets_and_the_key() {
        let world = World::default();
        let mut cr = setup_key("ci", serde_json::json!({}));
        let id = settle(&world, &mut cr).await.remote_id.unwrap();
        assert!(cr.cleanup(&world.env()).await.unwrap().is_some());
        assert!(world.store.get("vpn/ci").is_none());
        assert!(world.gateway.object(&id).is_none());
    }
}
