//! One reconcile per CRD, behind [`Reconcile`]: what the generic
//! controller of `adapters-inbound` calls once the CR's instance is
//! resolved and its gateway built. Each returns an [`Outcome`] the
//! controller turns into a status patch and Events — always through a
//! `ReasonCode`, never a free string.
//!
//! The shared machinery lives here: the instance gate, the namespace
//! policy, group references (D4), and [`sync`] — read by `remoteId`, create
//! when there is none (never adopt by name, D5), write only what drifted.

pub mod admission;
pub mod import;
pub mod reconcile_account_settings;
pub mod reconcile_group;
pub mod reconcile_identity_provider;
pub mod reconcile_instance;
pub mod reconcile_namespace_policy;
pub mod reconcile_network;
pub mod reconcile_objects;
pub mod reconcile_setup_key;

use api::common::{GroupRef, InstanceRef};
use domain::allow_list::{self, Decision};
use domain::error::ReasonCode;
use domain::model::{Kind, Object, drift};
use domain::{Advisory, Drift, Failure, RemoteWrite};
use serde_json::{Map, Value};

use crate::ports::{
    BoundInstance, ClusterReader, GatewayError, GatewayFactoryError, InstanceError, Named,
    Policies, RemoteGateway, SecretStoreFactory, StatusRecorder, instance_reason,
};

impl From<GatewayError> for Failure {
    fn from(err: GatewayError) -> Self {
        Failure::new(err.reason(), err.to_string())
    }
}

impl From<GatewayFactoryError> for Failure {
    fn from(err: GatewayFactoryError) -> Self {
        Failure::new(err.reason(), err.to_string())
    }
}

/// An instance that couldn't be resolved, as a failure.
pub fn instance_failure(err: InstanceError) -> Failure {
    Failure::new(instance_reason(&err), err.to_string())
}

fn cluster_failure(err: impl std::fmt::Display) -> Failure {
    Failure::new(ReasonCode::KubernetesApiError, err.to_string())
}

/// What a reconcile ended on.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The remote object this CR now owns, to record in its status.
    pub remote_id: Option<String>,
    /// The instance the CR was resolved to, to record in its status.
    pub instance: Option<BoundInstance>,
    /// `Ok(message)` for `Ready: True`.
    pub ready: Result<String, Failure>,
    /// Non-blocking conditions next to `Ready`.
    pub advisories: Vec<Advisory>,
    /// The write this reconcile made to NetBird, if any — counted in
    /// `weebo_netbird_remote_writes_total`. `None` when in sync.
    pub write: Option<RemoteWrite>,
    /// The fields put back in their desired state (a `DriftCorrected`
    /// Event names them).
    pub drift: Drift,
    /// More status fields, merged as is (`null` drops one).
    pub status: Map<String, Value>,
    /// `Normal` Events to announce (a rotation…).
    pub events: Vec<(ReasonCode, String)>,
}

impl Outcome {
    pub fn synced(remote_id: Option<String>, message: impl Into<String>) -> Self {
        Self {
            remote_id,
            instance: None,
            ready: Ok(message.into()),
            advisories: Vec::new(),
            write: None,
            drift: Drift::default(),
            status: Map::new(),
            events: Vec::new(),
        }
    }

    pub fn failed(failure: impl Into<Failure>) -> Self {
        Self {
            ready: Err(failure.into()),
            ..Self::synced(None, "")
        }
    }

    /// Records a write to NetBird (a drift correction keeps its own).
    pub fn wrote(mut self, write: Option<RemoteWrite>) -> Self {
        if self.write.is_none() {
            self.write = write;
        }
        self
    }

    /// Records the fields a drift correction wrote.
    pub fn corrected(mut self, drift: Drift) -> Self {
        if !drift.is_empty() {
            self.write = Some(RemoteWrite::Drift);
            for f in drift.fields() {
                self.drift.note(f, true);
            }
        }
        self
    }

    /// Records the instance the CR is bound to.
    pub fn on(mut self, instance: BoundInstance) -> Self {
        self.instance = Some(instance);
        self
    }

    pub fn field(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.status.insert(name.to_string(), value.into());
        self
    }

    pub fn event(mut self, reason: ReasonCode, note: impl Into<String>) -> Self {
        self.events.push((reason, note.into()));
        self
    }

    pub fn advisory(mut self, reason: ReasonCode, message: impl Into<String>) -> Self {
        self.advisories.push(Advisory {
            reason,
            message: message.into(),
        });
        self
    }

    /// The reason `Ready` ends on — what metrics and Events are keyed by.
    pub fn reason(&self) -> ReasonCode {
        match &self.ready {
            Ok(_) => ReasonCode::Reconciled,
            Err(f) => f.reason,
        }
    }
}

/// What a reconcile reaches, the CR's instance already resolved.
pub struct Env<'a> {
    pub gateway: &'a dyn RemoteGateway,
    pub cluster: &'a dyn ClusterReader,
    pub policies: &'a Policies,
    pub stores: &'a dyn SecretStoreFactory,
    pub instance: &'a BoundInstance,
    /// The CR's own status, written before the reconcile ends.
    pub status: &'a dyn StatusRecorder,
}

/// One reconcile per CRD.
#[async_trait::async_trait]
pub trait Reconcile: Send + Sync {
    /// The CRD's kind (`NetbirdGroup`), as metrics and Events name it.
    const KIND: &'static str;

    fn instance_ref(&self) -> Option<&InstanceRef>;

    /// Brings NetBird to the spec.
    async fn reconcile(&self, env: &Env<'_>) -> Outcome;

    /// The finalizer's cleanup: `Some(note)` when something was deleted
    /// (announced), `None` when there was nothing to (never created,
    /// `Orphan`). Already gone counts as deleted.
    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure>;
}

/// The instance answers with a supported version: its own reconcile says
/// so (`Ready`). Every other kind waits for it (`InstanceNotReady`).
pub async fn instance_ready(env: &Env<'_>) -> Result<(), Failure> {
    match env
        .cluster
        .instance_settings(env.instance)
        .await
        .map_err(cluster_failure)?
    {
        Some(s) if s.ready => Ok(()),
        Some(_) => Err(Failure::new(
            ReasonCode::InstanceNotReady,
            format!("{} is not Ready", env.instance),
        )),
        None => Err(Failure::new(
            ReasonCode::InstanceNotFound,
            format!("{} not found", env.instance),
        )),
    }
}

/// D7, for a namespaced CR bound to a cluster instance: the kind in its
/// namespace (`NamespaceNotAllowed`), then the groups it enters
/// (`GroupNotAllowed`) and the single peers it names. A local instance is
/// bounded by its namespace's own token instead.
pub async fn enforce(
    policies: &Policies,
    instance: Option<&BoundInstance>,
    namespace: &str,
    kind: allow_list::Kind,
    (groups, peers): (&[String], &[String]),
) -> Result<(), Failure> {
    if instance.is_some_and(|i| !i.governed_by_policy()) {
        return Ok(());
    }
    let rules: Vec<Vec<allow_list::Rule>> = policies
        .policies()
        .await
        .map_err(cluster_failure)?
        .iter()
        .map(|policy| policy.iter().map(|r| r.to_domain()).collect())
        .collect();
    if let Decision::Denied(why) = allow_list::evaluate(namespace, kind, &[], &[], &rules) {
        return Err(Failure::new(ReasonCode::NamespaceNotAllowed, why));
    }
    match allow_list::evaluate(namespace, kind, groups, peers, &rules) {
        Decision::Allowed => Ok(()),
        Decision::Denied(why) => Err(Failure::new(ReasonCode::GroupNotAllowed, why)),
    }
}

/// The names a policy sees of the groups a CR enters.
pub fn policy_names<'g>(refs: impl IntoIterator<Item = &'g GroupRef>) -> Vec<String> {
    refs.into_iter()
        .map(|r| r.policy_name().to_string())
        .collect()
}

/// Resolves group references to NetBird ids (D4): a `NetbirdGroup` by its
/// status, an external group by its NetBird name (the list read once).
pub struct Groups<'e> {
    env: &'e Env<'e>,
    remote: Option<Vec<Named>>,
}

impl<'e> Groups<'e> {
    pub fn new(env: &'e Env<'e>) -> Self {
        Self { env, remote: None }
    }

    pub async fn ids(&mut self, refs: &[GroupRef]) -> Result<Vec<String>, Failure> {
        let mut ids = Vec::with_capacity(refs.len());
        for r in refs {
            ids.push(self.id(r).await?);
        }
        Ok(ids)
    }

    pub async fn id(&mut self, r: &GroupRef) -> Result<String, Failure> {
        if let Some(name) = &r.name {
            return self.declared(name).await;
        }
        let Some(external) = &r.external else {
            return Err(Failure::new(
                ReasonCode::InvalidSpec,
                "a group reference names neither name nor external",
            ));
        };
        if self.remote.is_none() {
            self.remote = Some(self.env.gateway.groups().await?);
        }
        let matching: Vec<&Named> = self
            .remote
            .iter()
            .flatten()
            .filter(|g| &g.name == external)
            .collect();
        match matching.as_slice() {
            [one] => Ok(one.id.clone()),
            [] => Err(Failure::new(
                ReasonCode::GroupNotFound,
                format!("NetBird has no group named {external:?}"),
            )),
            _ => Err(Failure::new(
                ReasonCode::GroupAmbiguous,
                format!("NetBird has {} groups named {external:?}", matching.len()),
            )),
        }
    }

    async fn declared(&self, name: &str) -> Result<String, Failure> {
        let not_ready = |why: String| Failure::new(ReasonCode::ReferenceNotReady, why);
        let state = self
            .env
            .cluster
            .group(name)
            .await
            .map_err(cluster_failure)?
            .ok_or_else(|| not_ready(format!("NetbirdGroup {name:?} not found")))?;
        if state
            .instance
            .as_ref()
            .is_some_and(|i| i != self.env.instance)
        {
            return Err(not_ready(format!(
                "NetbirdGroup {name:?} lives on another instance than {}",
                self.env.instance
            )));
        }
        match (state.ready, state.remote_id) {
            (true, Some(id)) => Ok(id),
            _ => Err(not_ready(format!("NetbirdGroup {name:?} is not Ready yet"))),
        }
    }
}

/// A peer by its NetBird name.
pub async fn peer_id(env: &Env<'_>, name: &str) -> Result<String, Failure> {
    let peers = env.gateway.peers().await?;
    let matching: Vec<&Named> = peers.iter().filter(|p| p.name == name).collect();
    match matching.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(Failure::new(
            ReasonCode::PeerNotFound,
            format!("NetBird has no peer named {name:?}"),
        )),
        _ => Err(Failure::new(
            ReasonCode::PeerAmbiguous,
            format!("NetBird has {} peers named {name:?}", matching.len()),
        )),
    }
}

/// What [`sync`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synced {
    pub id: String,
    pub write: Option<RemoteWrite>,
    pub drift: Drift,
}

/// [`sync`] for the CR's own object: a created id is recorded in the
/// status (with the instance) before anything else runs.
pub async fn sync_own(
    env: &Env<'_>,
    kind: &Kind,
    remote_id: Option<&str>,
    desired: &Object,
) -> Result<Synced, Failure> {
    sync_own_or_create(env, kind, remote_id, desired, desired).await
}

/// [`sync_or_create`] for the CR's own object, recording a created id.
pub async fn sync_own_or_create(
    env: &Env<'_>,
    kind: &Kind,
    remote_id: Option<&str>,
    desired: &Object,
    created: &Object,
) -> Result<Synced, Failure> {
    let synced = sync_or_create(env.gateway, kind, remote_id, desired, created).await?;
    if synced.write == Some(RemoteWrite::Created) {
        record_id(env, &synced.id).await?;
    }
    Ok(synced)
}

/// Records `id` as the CR's `remoteId` (with its instance) right away.
pub async fn record_id(env: &Env<'_>, id: &str) -> Result<(), Failure> {
    env.status
        .record(serde_json::json!({ "remoteId": id, "instance": env.instance }))
        .await
        .map_err(cluster_failure)
}

/// Reads the object by `remote_id` (D5): none recorded, or gone from
/// NetBird, creates it; else compares and writes only what drifted.
pub async fn sync(
    gateway: &dyn RemoteGateway,
    kind: &Kind,
    remote_id: Option<&str>,
    desired: &Object,
) -> Result<Synced, Failure> {
    sync_or_create(gateway, kind, remote_id, desired, desired).await
}

/// [`sync`], creating from `created` (a write-only field sent at creation
/// only, such as a client secret) when the object is new or gone.
pub async fn sync_or_create(
    gateway: &dyn RemoteGateway,
    kind: &Kind,
    remote_id: Option<&str>,
    desired: &Object,
    created: &Object,
) -> Result<Synced, Failure> {
    let remote = match remote_id {
        Some(id) => gateway.read(kind, id).await?.map(|r| (id, r)),
        None => None,
    };
    let Some((id, remote)) = remote else {
        let created = gateway.create(kind, created).await?;
        return Ok(Synced {
            id: created.id,
            write: Some(RemoteWrite::Created),
            drift: Drift::default(),
        });
    };
    let drift = drift(desired, &remote);
    if !drift.is_empty() {
        gateway.update(kind, id, desired).await?;
    }
    Ok(Synced {
        id: id.to_string(),
        write: None,
        drift,
    })
}

/// Deletes `id`: `true` when deleted, `false` when already gone.
pub async fn delete(gateway: &dyn RemoteGateway, kind: &Kind, id: &str) -> Result<bool, Failure> {
    match gateway.delete(kind, id).await {
        Ok(()) => Ok(true),
        Err(GatewayError::NotFound(_)) => Ok(false),
        // NetBird answers 400 "group has been linked to …".
        Err(GatewayError::Refused(why)) if *kind == Kind::Group => {
            Err(Failure::new(ReasonCode::GroupInUse, why))
        }
        Err(e) => Err(e.into()),
    }
}

/// The message of a synced object.
pub fn synced_message(kind: &Kind, name: &str, synced: &Synced) -> String {
    match synced.write {
        Some(RemoteWrite::Created) => format!("{} {name:?} created", kind.name()),
        _ if !synced.drift.is_empty() => format!("{} {name:?} synced", kind.name()),
        _ => format!("{} {name:?} in sync", kind.name()),
    }
}

/// The outcome of a single-object kind once [`sync`] ran.
pub fn outcome_of(kind: &Kind, name: &str, synced: Result<Synced, Failure>) -> Outcome {
    match synced {
        Ok(s) => Outcome::synced(Some(s.id.clone()), synced_message(kind, name, &s))
            .wrote(s.write)
            .corrected(s.drift),
        Err(f) => Outcome::failed(f),
    }
}

/// `metadata.name` (always set on a stored CR).
pub fn name_of(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> &str {
    meta.name.as_deref().unwrap_or_default()
}

/// A spec NetBird would refuse.
pub fn invalid(why: impl Into<String>) -> Failure {
    Failure::new(ReasonCode::InvalidSpec, why)
}

/// The `remoteId` a CR's status records.
pub fn recorded_id(status: Option<&api::status::Status>) -> Option<&str> {
    status.and_then(|s| s.remote_id.as_deref())
}

/// The cleanup of a single-object kind: deletes `remote_id` unless the CR
/// says `Orphan`.
pub async fn cleanup_one(
    env: &Env<'_>,
    kind: &Kind,
    policy: api::common::DeletionPolicy,
    remote_id: Option<&str>,
) -> Result<Option<String>, Failure> {
    let Some(id) = remote_id else {
        return Ok(None);
    };
    if policy == api::common::DeletionPolicy::Orphan {
        return Ok(None);
    }
    delete(env.gateway, kind, id).await?;
    Ok(Some(format!("{} {id} deleted", kind.name())))
}

/// A namespaced CR's namespace (always set on a stored one).
pub fn namespace_of(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> &str {
    meta.namespace.as_deref().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use api::common::DeletionPolicy;
    use domain::model::Group;

    use super::*;
    use crate::ports::BoundInstance;
    use crate::test_support::World;

    fn group_ref(v: serde_json::Value) -> GroupRef {
        serde_json::from_value(v).unwrap()
    }

    fn reason<T: std::fmt::Debug>(r: Result<T, Failure>) -> ReasonCode {
        r.unwrap_err().reason
    }

    #[tokio::test]
    async fn group_references_resolve_or_say_why_not() {
        let world = World::default();
        world.cluster.add_group("admins", "g-admins");
        for name in ["ops", "dup", "dup"] {
            world
                .gateway
                .seed(Kind::Group, Object::Group(Group { name: name.into() }));
        }
        let env = world.env();
        let mut groups = Groups::new(&env);
        let ids = groups
            .ids(&[
                group_ref(serde_json::json!({"name": "admins"})),
                group_ref(serde_json::json!({"external": "ops"})),
            ])
            .await
            .unwrap();
        assert_eq!(ids[0], "g-admins");
        assert!(world.gateway.object(&ids[1]).is_some());
        let id = |v| group_ref(v);
        assert_eq!(
            reason(groups.id(&id(serde_json::json!({}))).await),
            ReasonCode::InvalidSpec
        );
        assert_eq!(
            reason(
                groups
                    .id(&id(serde_json::json!({"external": "none"})))
                    .await
            ),
            ReasonCode::GroupNotFound
        );
        assert_eq!(
            reason(groups.id(&id(serde_json::json!({"external": "dup"}))).await),
            ReasonCode::GroupAmbiguous
        );
        assert_eq!(
            reason(groups.id(&id(serde_json::json!({"name": "absent"}))).await),
            ReasonCode::ReferenceNotReady
        );

        // A NetbirdGroup of another instance is not a reference to follow.
        let elsewhere = World {
            instance: BoundInstance::cluster("other"),
            ..World::default()
        };
        elsewhere.cluster.add_group("admins", "g-admins");
        let env = elsewhere.env();
        let e = Groups::new(&env)
            .id(&id(serde_json::json!({"name": "admins"})))
            .await
            .unwrap_err();
        assert_eq!(e.reason, ReasonCode::ReferenceNotReady);
        assert!(e.message.contains("another instance"), "{}", e.message);
    }

    #[tokio::test]
    async fn peers_are_found_by_name() {
        let world = World::default();
        world.gateway.add_peer("p1", "gw");
        world.gateway.add_peer("p2", "twin");
        world.gateway.add_peer("p3", "twin");
        let env = world.env();
        assert_eq!(peer_id(&env, "gw").await.unwrap(), "p1");
        assert_eq!(
            reason(peer_id(&env, "none").await),
            ReasonCode::PeerNotFound
        );
        assert_eq!(
            reason(peer_id(&env, "twin").await),
            ReasonCode::PeerAmbiguous
        );
    }

    #[tokio::test]
    async fn deletes_map_netbird_answers() {
        let world = World::default();
        let env = world.env();
        let id = world
            .gateway
            .seed(Kind::Group, Object::Group(Group { name: "g".into() }));
        assert_eq!(
            cleanup_one(&env, &Kind::Group, DeletionPolicy::Orphan, Some(&id)).await,
            Ok(None)
        );
        assert_eq!(
            cleanup_one(&env, &Kind::Group, DeletionPolicy::Delete, None).await,
            Ok(None)
        );
        assert!(
            cleanup_one(&env, &Kind::Group, DeletionPolicy::Delete, Some(&id))
                .await
                .unwrap()
                .is_some()
        );
        // Already gone counts as deleted.
        assert_eq!(delete(&world.gateway, &Kind::Group, &id).await, Ok(false));

        world
            .gateway
            .fail_with(Some(GatewayError::Refused("group has been linked".into())));
        assert_eq!(
            reason(delete(&world.gateway, &Kind::Group, "g").await),
            ReasonCode::GroupInUse
        );
        assert_eq!(
            reason(delete(&world.gateway, &Kind::Policy, "p").await),
            ReasonCode::RemoteError
        );
        world
            .gateway
            .fail_with(Some(GatewayError::Unavailable("down".into())));
        assert_eq!(
            reason(delete(&world.gateway, &Kind::Group, "g").await),
            ReasonCode::NetbirdUnavailable
        );
    }

    #[test]
    fn failures_carry_the_reason_of_their_error() {
        let f = Failure::from(GatewayFactoryError::TokenSecret("gone".into()));
        assert_eq!(f.reason, ReasonCode::TokenSecretMissing);
        assert_eq!(invalid("no").reason, ReasonCode::InvalidSpec);
        let f = cluster_failure("apiserver down");
        assert_eq!(f.reason, ReasonCode::KubernetesApiError);
        assert_eq!(f.message, "apiserver down");
        let outcome = Outcome::synced(None, "")
            .wrote(Some(RemoteWrite::Created))
            .wrote(Some(RemoteWrite::Drift));
        assert_eq!(outcome.write, Some(RemoteWrite::Created));
    }
}
