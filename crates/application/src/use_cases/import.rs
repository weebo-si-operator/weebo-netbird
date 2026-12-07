//! Binding a CR to an object NetBird already holds (D14, D27), for the
//! importer: the CR names the NetBird id in its `import-pending`
//! annotation, [`plan`] checks the adoption, in order:
//!
//! 1. the remote object exists;
//! 2. no other CR claims it (`RemoteObjectClaimed`);
//! 3. a setup key's targets already hold its value (the masked prefix
//!    matches, D27) and are free or this CR's: nothing is rotated;
//! 4. the spec is compatible: the CR's own reconcile runs against the
//!    object without writing anything, and what it would write is the drift
//!    its first real reconcile corrects. Only what the operator can't fix
//!    is refused: a setup key it would have to re-issue (D10).
//!
//! The importer then seeds the status the plan returns and lifts the
//! annotation. Never by name (D5): the id is the user's.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use api::common::SecretTarget;
use api::status::{NamedId, Status};
use api::{
    ANNOTATIONS, NetbirdAccountSettings, NetbirdGroup, NetbirdIdentityProvider,
    NetbirdNameserverGroup, NetbirdNetwork, NetbirdPolicy, NetbirdRoute, NetbirdSetupKey,
};
use domain::error::ReasonCode;
use domain::model::{AccountSettings, Kind, Object, ResourceRef, matches_prefix, resource_type};
use domain::{Failure, RemoteWrite};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Map, Value};

use super::{Env, Reconcile, name_of};
use crate::ports::{
    BoundInstance, ClusterError, ClusterReader, Created, GatewayError, InstanceSettings, Named,
    NewToken, RefState, RemoteGateway, SecretOwner, SecretStore, SecretStoreError,
    SecretStoreFactory, Token,
};

/// A kind the importer adopts.
#[async_trait::async_trait]
pub trait Importable: Reconcile + Clone {
    /// The NetBird kind its id names; `None`: the account (its id).
    const REMOTE: Option<Kind>;

    fn object_meta(&self) -> &ObjectMeta;
    fn status_mut(&mut self) -> &mut Option<Status>;

    /// Records the CR, seeded with `status`, for the CRs referencing it.
    fn planned(&self, _status: Status, _planned: &mut Planned) {}

    /// Status fields to seed next to `remoteId`, and warnings.
    async fn seeds(
        &self,
        _id: &str,
        _env: &Env<'_>,
    ) -> Result<(Map<String, Value>, Vec<String>), Failure> {
        Ok(Default::default())
    }
}

macro_rules! importable {
    ($($kind:ty => $remote:expr),+ $(,)?) => {$(
        #[async_trait::async_trait]
        impl Importable for $kind {
            const REMOTE: Option<Kind> = $remote;
            fn object_meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn status_mut(&mut self) -> &mut Option<Status> {
                &mut self.status
            }
        }
    )+};
}
importable!(
    NetbirdAccountSettings => None,
    NetbirdIdentityProvider => Some(Kind::IdentityProvider),
    NetbirdPolicy => Some(Kind::Policy),
    NetbirdRoute => Some(Kind::Route),
    NetbirdNameserverGroup => Some(Kind::NameserverGroup),
);

#[async_trait::async_trait]
impl Importable for NetbirdGroup {
    const REMOTE: Option<Kind> = Some(Kind::Group);
    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn status_mut(&mut self) -> &mut Option<Status> {
        &mut self.status
    }
    fn planned(&self, status: Status, planned: &mut Planned) {
        planned.groups.insert(
            name_of(&self.metadata).to_string(),
            RefState {
                remote_id: status.remote_id,
                ready: true,
                instance: status.instance,
                resources: BTreeMap::new(),
                remote_name: Some(self.remote_name()),
            },
        );
    }
}

#[async_trait::async_trait]
impl Importable for NetbirdSetupKey {
    const REMOTE: Option<Kind> = Some(Kind::SetupKey);
    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn status_mut(&mut self) -> &mut Option<Status> {
        &mut self.status
    }

    /// The expiry the key is assumed created with (NetBird keeps only the
    /// date), and the current `rotate-secret` nonce as already applied:
    /// importing never rotates (D14).
    async fn seeds(
        &self,
        _id: &str,
        _env: &Env<'_>,
    ) -> Result<(Map<String, Value>, Vec<String>), Failure> {
        let mut seed = Map::new();
        seed.insert("keyExpiresIn".into(), self.spec.expires_in.into());
        if let Some(nonce) = ANNOTATIONS.rotate_nonce(&self.metadata) {
            seed.insert("lastRotation".into(), nonce.into());
        }
        Ok((seed, Vec::new()))
    }
}

#[async_trait::async_trait]
impl Importable for NetbirdNetwork {
    const REMOTE: Option<Kind> = Some(Kind::Network);
    fn object_meta(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn status_mut(&mut self) -> &mut Option<Status> {
        &mut self.status
    }

    fn planned(&self, status: Status, planned: &mut Planned) {
        let resources = (status.resources.iter())
            .filter_map(|r| {
                let spec = self.spec.resources.iter().find(|s| s.name == r.name)?;
                let kind = resource_type(&spec.address).to_string();
                let id = r.id.clone();
                Some((r.name.clone(), ResourceRef { id, kind }))
            })
            .collect();
        let key = (
            self.metadata.namespace.clone().unwrap_or_default(),
            name_of(&self.metadata).to_string(),
        );
        let state = RefState {
            remote_id: status.remote_id,
            ready: true,
            instance: status.instance,
            resources,
            remote_name: None,
        };
        planned.networks.insert(key, state);
    }

    /// The network's resources matched by name; its routers (NetBird
    /// gives them no name) by [`pair_routers`], the
    /// reconcile correcting what differs. A remote part the spec doesn't
    /// name is left alone.
    async fn seeds(
        &self,
        id: &str,
        env: &Env<'_>,
    ) -> Result<(Map<String, Value>, Vec<String>), Failure> {
        let mut warnings = Vec::new();
        let kind = Kind::NetworkResource { network: id.into() };
        let mut by_name = BTreeMap::new();
        for rid in env.gateway.ids(&kind).await? {
            if let Some(Object::NetworkResource(r)) = env.gateway.read(&kind, &rid).await? {
                by_name.insert(r.name, rid);
            }
        }
        let resources: Vec<NamedId> = (self.spec.resources.iter())
            .filter_map(|r| {
                by_name.remove(&r.name).map(|id| NamedId {
                    name: r.name.clone(),
                    id,
                })
            })
            .collect();
        for (name, rid) in by_name {
            warnings.push(format!(
                "network resource {name:?} ({rid}) is not in the spec: left as is"
            ));
        }
        let (routers, unnamed) = pair_routers(self, id, env).await?;
        for rid in unnamed {
            warnings.push(format!(
                "network router {rid} is not in the spec: left as is"
            ));
        }
        let mut seed = Map::new();
        seed.insert("resources".into(), json(&resources)?);
        seed.insert("routers".into(), json(&routers)?);
        Ok((seed, warnings))
    }
}

/// What a router routes through: its peer id, or its peer group ids.
type Via = (String, std::collections::BTreeSet<String>);

/// The spec's routers paired with NetBird's (which have no name),
/// and the remote ones left unpaired. A spec router and a remote one
/// routing through the same peer or peer groups, the only ones to do
/// so on either side, are paired; the rest in NetBird's list order
/// (the reconcile then rewrites what differs). A spec router whose
/// peer or groups don't resolve is paired by order.
async fn pair_routers(
    cr: &NetbirdNetwork,
    network: &str,
    env: &Env<'_>,
) -> Result<(Vec<NamedId>, Vec<String>), Failure> {
    let kind = Kind::NetworkRouter {
        network: network.into(),
    };
    let mut remote: Vec<(String, Option<Via>)> = Vec::new();
    for rid in env.gateway.ids(&kind).await? {
        let via = match env.gateway.read(&kind, &rid).await? {
            Some(Object::NetworkRouter(r)) => Some((r.peer, r.peer_groups.into_iter().collect())),
            _ => None,
        };
        remote.push((rid, via));
    }
    let mut groups = super::Groups::new(env);
    let mut peers = super::Peers::new(env, None, &cr.metadata);
    let mut wanted: Vec<Option<Via>> = Vec::new();
    for r in &cr.spec.routers {
        let peer = match &r.peer {
            Some(name) => peers.id(name).await.ok(),
            None => Some(String::new()),
        };
        let ids = groups.ids(&r.peer_groups).await.ok();
        wanted.push(peer.zip(ids.map(|g| g.into_iter().collect())));
    }
    let paired: Vec<Option<String>> = (wanted.iter())
        .map(|via| {
            let via = via.as_ref()?;
            let alone = wanted.iter().filter(|w| w.as_ref() == Some(via)).count() == 1;
            let hits: Vec<&String> = (remote.iter())
                .filter(|(_, v)| v.as_ref() == Some(via))
                .map(|(rid, _)| rid)
                .collect();
            match hits.as_slice() {
                [rid] if alone => Some((*rid).clone()),
                _ => None,
            }
        })
        .collect();
    remote.retain(|(rid, _)| !paired.contains(&Some(rid.clone())));
    let mut rest = remote.into_iter().map(|(rid, _)| rid);
    let routers = (cr.spec.routers.iter().zip(paired))
        .filter_map(|(r, id)| {
            Some(NamedId {
                name: r.name.clone(),
                id: id.or_else(|| rest.next())?,
            })
        })
        .collect();
    Ok((routers, rest.collect()))
}

fn json<T: serde::Serialize>(value: &T) -> Result<Value, Failure> {
    serde_json::to_value(value).map_err(|e| Failure::new(ReasonCode::InvalidSpec, e.to_string()))
}

/// The id the CR names in its `import-pending` annotation (`"true"` names
/// none: the kit's own pause).
pub fn pending_id(meta: &ObjectMeta) -> Option<&str> {
    ANNOTATIONS
        .get(meta, weebo_kit_api::annotations::IMPORT_PENDING)
        .map(str::trim)
        .filter(|id| !id.is_empty() && *id != "true")
}

/// The id a CR is recorded under by [`ClusterReader::claimants`].
pub fn owner_id(kind: &str, meta: &ObjectMeta) -> String {
    match meta.namespace.as_deref() {
        Some(ns) => format!("{kind}/{ns}/{}", name_of(meta)),
        None => format!("{kind}/{}", name_of(meta)),
    }
}

/// What a setup key's secret target holds before the import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// Already this CR's, with the value under its key, if any.
    Ours(Option<String>),
    /// Nobody's (written by Terraform, by hand), with the value.
    Free(Option<String>),
    /// Another owner's.
    Foreign(String),
}

/// A secret target as the importer found it: the key the value is under,
/// and what it holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Look {
    pub target: SecretTarget,
    pub key: String,
    pub held: Held,
}

/// What the importer does once the plan is accepted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    /// The status to seed: `remoteId`, `instance`, and per kind more.
    pub seed: Map<String, Value>,
    /// What the first reconcile will write (`update policy 3`…).
    pub writes: Vec<String>,
    /// The fields it will correct.
    pub drift: Vec<String>,
    pub warnings: Vec<String>,
    /// The setup key's targets to take over (record this CR as owner of
    /// the value under `key`, never rewriting it), as they were looked at:
    /// one changed since is not taken.
    pub claims: Vec<Look>,
}

/// Options of an import run.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// A setup key whose targets hold no value is imported anyway and
    /// re-issued by the operator (D26); without it, refused.
    pub rotate: bool,
}

/// D14/D27: the value a target holds, checked against the key's masked
/// prefix. `Ok(None)`: no value, allowed with `rotate` only.
fn check_value(look: &Look, prefix: Option<&str>, rotate: bool) -> Result<Option<String>, Failure> {
    let name = &look.target.name;
    let value = match &look.held {
        Held::Foreign(other) => {
            return Err(Failure::new(
                ReasonCode::RemoteObjectClaimed,
                format!("secret target {name:?} belongs to {other}"),
            ));
        }
        Held::Ours(v) | Held::Free(v) => v,
    };
    match value {
        None if rotate => Ok(None),
        None => Err(Failure::new(
            ReasonCode::SecretTargetFailed,
            format!(
                "secret target {name:?} holds no value under {:?}: NetBird shows a setup key only \
                 at creation, so importing it would issue a new one; pass --rotate to accept that",
                look.key
            ),
        )),
        Some(v) => match prefix {
            Some(p) if !matches_prefix(v, p) => Err(Failure::new(
                ReasonCode::SetupKeyValueMismatch,
                format!("secret target {name:?} holds another key than {p}"),
            )),
            _ => Ok(Some(v.clone())),
        },
    }
}

/// Checks that `cr` can be bound to NetBird object `id` (see the module
/// doc). `looks`: a setup key's targets, as the importer found them.
/// `planned`: the groups and networks accepted earlier in the run, which
/// later CRs reference (a dry run seeds none of them); this one is added.
pub async fn plan<K: Importable>(
    cr: &K,
    id: &str,
    env: &Env<'_>,
    looks: &[Look],
    options: Options,
    planned: &mut Planned,
) -> Result<Plan, Failure> {
    let not_found = || {
        Failure::new(
            ReasonCode::RemoteError,
            format!(
                "{} has no {} {id}",
                env.instance,
                kind_name(K::REMOTE.as_ref())
            ),
        )
    };
    // 1. The remote object exists.
    let remote = match &K::REMOTE {
        Some(kind) => Some(env.gateway.read(kind, id).await?.ok_or_else(not_found)?),
        None => {
            let (account, _) = env.gateway.account().await?;
            if account != id {
                return Err(not_found());
            }
            None
        }
    };
    // 2. Nobody else claims it.
    let me = owner_id(K::KIND, cr.object_meta());
    let claimants = env
        .cluster
        .claimants(K::KIND, id, env.instance)
        .await
        .map_err(|e| Failure::new(ReasonCode::KubernetesApiError, e.to_string()))?;
    if let Some(other) = claimants.iter().find(|c| **c != me) {
        return Err(Failure::new(
            ReasonCode::RemoteObjectClaimed,
            format!(
                "{} {id} is already owned by {other}",
                kind_name(K::REMOTE.as_ref())
            ),
        ));
    }
    // 3. A setup key's value is where the CR says, and free to take.
    let prefix = match &remote {
        Some(Object::SetupKey(k)) => k.prefix.as_deref(),
        _ => None,
    };
    let mut held = Vec::with_capacity(looks.len());
    let mut claims = Vec::new();
    for look in looks {
        let value = check_value(look, prefix, options.rotate)?;
        if let Held::Free(_) = look.held {
            claims.push(look.clone());
        }
        held.push((
            look.target.clone(),
            value
                .map(|v| BTreeMap::from([(look.key.clone(), v)]))
                .unwrap_or_default(),
        ));
    }
    // 4. What the first reconcile would write.
    let (more, mut warnings) = cr.seeds(id, env).await?;
    let mut seed = Map::new();
    seed.insert("remoteId".into(), id.into());
    seed.insert("instance".into(), json(env.instance)?);
    seed.extend(more);
    let mut probe = cr.clone();
    *probe.status_mut() = Some(
        serde_json::from_value(Value::Object(seed.clone()))
            .map_err(|e| Failure::new(ReasonCode::InvalidSpec, e.to_string()))?,
    );
    let dry = DryRun {
        inner: env.gateway,
        writes: Mutex::default(),
    };
    let cluster = Importing {
        inner: env.cluster,
        planned,
    };
    let store = env
        .stores
        .store_for(env.instance)
        .await
        .map_err(|e| Failure::new(ReasonCode::SecretTargetFailed, e.to_string()))?;
    let stores = HeldStores(Arc::new(HeldStore {
        default_backend: store.default_backend(),
        held,
    }));
    let outcome = probe
        .reconcile(&Env {
            gateway: &dry,
            cluster: &cluster,
            policies: env.policies,
            stores: &stores,
            instance: env.instance,
            status: &crate::ports::NoRecord,
        })
        .await;
    let writes = dry.writes.into_inner().unwrap_or_else(|p| p.into_inner());
    match outcome.ready {
        // D7: a CR its namespace may not have must never seed a `remoteId`
        // (deleting it would then delete another's object).
        Err(f)
            if matches!(
                f.reason,
                ReasonCode::DisruptiveUpdateRefused
                    | ReasonCode::NamespaceNotAllowed
                    | ReasonCode::GroupNotAllowed
            ) =>
        {
            return Err(f);
        }
        Err(f) => warnings.push(format!(
            "the first reconcile will fail until fixed: {}: {}",
            f.reason.as_str(),
            f.message
        )),
        Ok(_) => {}
    }
    let reissues = K::REMOTE == Some(Kind::SetupKey)
        && (outcome.write == Some(RemoteWrite::Created)
            || writes.iter().any(|w| w.starts_with("create")));
    if reissues && !options.rotate {
        return Err(Failure::new(
            ReasonCode::DisruptiveUpdateRefused,
            format!("the operator would issue a new key in place of {id}: {writes:?}"),
        ));
    }
    if let Some(status) = probe.status_mut().take() {
        cr.planned(status, planned);
    }
    Ok(Plan {
        seed,
        writes,
        drift: outcome
            .drift
            .fields()
            .iter()
            .map(|f| f.to_string())
            .collect(),
        warnings,
        claims,
    })
}

fn kind_name(kind: Option<&Kind>) -> &'static str {
    kind.map_or("account", Kind::name)
}

/// Reads through, records every write instead of making it.
struct DryRun<'a> {
    inner: &'a dyn RemoteGateway,
    writes: Mutex<Vec<String>>,
}

impl DryRun<'_> {
    fn wrote(&self, what: String) {
        self.writes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(what);
    }
}

#[async_trait::async_trait]
impl RemoteGateway for DryRun<'_> {
    async fn version(&self) -> Result<String, GatewayError> {
        self.inner.version().await
    }
    async fn read(&self, kind: &Kind, id: &str) -> Result<Option<Object>, GatewayError> {
        self.inner.read(kind, id).await
    }
    async fn ids(&self, kind: &Kind) -> Result<Vec<String>, GatewayError> {
        self.inner.ids(kind).await
    }
    async fn named(&self, kind: &Kind) -> Result<Vec<Named>, GatewayError> {
        self.inner.named(kind).await
    }
    async fn create(&self, kind: &Kind, _object: &Object) -> Result<Created, GatewayError> {
        self.wrote(format!("create {}", kind.name()));
        Ok(Created {
            id: "dry-run".into(),
            secret: Some("dry-run".into()),
        })
    }
    async fn update(&self, kind: &Kind, id: &str, _object: &Object) -> Result<(), GatewayError> {
        self.wrote(format!("update {} {id}", kind.name()));
        Ok(())
    }
    async fn delete(&self, kind: &Kind, id: &str) -> Result<(), GatewayError> {
        self.wrote(format!("delete {} {id}", kind.name()));
        Ok(())
    }
    async fn groups(&self) -> Result<Vec<Named>, GatewayError> {
        self.inner.groups().await
    }
    async fn peers(&self) -> Result<Vec<Named>, GatewayError> {
        self.inner.peers().await
    }
    async fn posture_checks(&self) -> Result<Vec<Named>, GatewayError> {
        self.inner.posture_checks().await
    }
    async fn account(&self) -> Result<(String, AccountSettings), GatewayError> {
        self.inner.account().await
    }
    async fn update_account(&self, _id: &str, _: &AccountSettings) -> Result<(), GatewayError> {
        self.wrote("update account".into());
        Ok(())
    }
    async fn dns_disabled_groups(&self) -> Result<Vec<String>, GatewayError> {
        self.inner.dns_disabled_groups().await
    }
    async fn set_dns_disabled_groups(&self, _groups: &[String]) -> Result<(), GatewayError> {
        self.wrote("update dns settings".into());
        Ok(())
    }
    async fn service_user(&self, name: &str) -> Result<Option<String>, GatewayError> {
        self.inner.service_user(name).await
    }
    async fn tokens(&self, user: &str) -> Result<Vec<Token>, GatewayError> {
        self.inner.tokens(user).await
    }
    async fn create_token(&self, _: &str, _: &str, _: u32) -> Result<NewToken, GatewayError> {
        Err(GatewayError::Refused(
            "no token is created on import".into(),
        ))
    }
    async fn delete_token(&self, _: &str, _: &str) -> Result<(), GatewayError> {
        Err(GatewayError::Refused(
            "no token is deleted on import".into(),
        ))
    }
}

/// The cluster during an import: a referenced group or network that has
/// its id counts as ready (imported in the same run, not reconciled yet),
/// and so does the instance.
struct Importing<'a> {
    inner: &'a dyn ClusterReader,
    planned: &'a Planned,
}

/// The groups (by name) and networks (by namespace and name) a run has
/// accepted so far, as the CRs referencing them will see them.
#[derive(Debug, Default)]
pub struct Planned {
    groups: BTreeMap<String, RefState>,
    networks: BTreeMap<(String, String), RefState>,
}

impl Importing<'_> {
    fn ready(&self, state: Option<&RefState>) -> Option<RefState> {
        // The instance recorded when it was planned: a reference from
        // another instance stays refused.
        state.map(|s| RefState {
            ready: true,
            ..s.clone()
        })
    }
}

#[async_trait::async_trait]
impl ClusterReader for Importing<'_> {
    async fn group(&self, name: &str) -> Result<Option<RefState>, ClusterError> {
        if let Some(state) = self.ready(self.planned.groups.get(name)) {
            return Ok(Some(state));
        }
        Ok(self.inner.group(name).await?.map(with_id_ready))
    }
    async fn network(&self, namespace: &str, name: &str) -> Result<Option<RefState>, ClusterError> {
        let key = (namespace.to_string(), name.to_string());
        if let Some(state) = self.ready(self.planned.networks.get(&key)) {
            return Ok(Some(state));
        }
        Ok(self
            .inner
            .network(namespace, name)
            .await?
            .map(with_id_ready))
    }
    async fn network_resource_users(
        &self,
        namespace: &str,
        network: &str,
    ) -> Result<Vec<(String, String)>, ClusterError> {
        self.inner.network_resource_users(namespace, network).await
    }
    async fn account_settings_on(
        &self,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        self.inner.account_settings_on(instance).await
    }
    /// Ready: the importer just reached NetBird through it, and the drift
    /// is what matters here, not the instance's own reconcile.
    async fn instance_settings(
        &self,
        instance: &BoundInstance,
    ) -> Result<Option<InstanceSettings>, ClusterError> {
        Ok(self.inner.instance_settings(instance).await?.map(|mut s| {
            s.ready = true;
            s
        }))
    }
    async fn claimants(
        &self,
        kind: &str,
        remote_id: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        self.inner.claimants(kind, remote_id, instance).await
    }
    async fn policies_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        self.inner.policies_named(name, instance).await
    }
    async fn groups_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        self.inner.groups_named(name, instance).await
    }
    async fn secret_value(
        &self,
        secret: &api::common::SecretKeyRef,
    ) -> Result<Option<String>, ClusterError> {
        self.inner.secret_value(secret).await
    }
    async fn secret_manager(
        &self,
        secret: &api::common::SecretKeyRef,
    ) -> Result<Option<String>, ClusterError> {
        self.inner.secret_manager(secret).await
    }
    async fn write_secret_value(
        &self,
        _secret: &api::common::SecretKeyRef,
        _value: &str,
    ) -> Result<(), ClusterError> {
        Err(ClusterError("no Secret is written on import".into()))
    }
}

fn with_id_ready(mut state: RefState) -> RefState {
    state.ready |= state.remote_id.is_some();
    state
}

/// A store holding what the targets were found with; writes nothing.
struct HeldStore {
    default_backend: api::common::SecretStoreBackend,
    held: Vec<(SecretTarget, BTreeMap<String, String>)>,
}

#[async_trait::async_trait]
impl SecretStore for HeldStore {
    fn default_backend(&self) -> api::common::SecretStoreBackend {
        self.default_backend
    }
    async fn write(
        &self,
        _target: &SecretTarget,
        _owner: &SecretOwner<'_>,
        _data: &BTreeMap<String, String>,
    ) -> Result<(), SecretStoreError> {
        Ok(())
    }
    async fn exists(
        &self,
        target: &SecretTarget,
        owner: &SecretOwner<'_>,
    ) -> Result<bool, SecretStoreError> {
        Ok(self.read(target, owner).await?.is_some())
    }
    async fn read(
        &self,
        target: &SecretTarget,
        _owner: &SecretOwner<'_>,
    ) -> Result<Option<BTreeMap<String, String>>, SecretStoreError> {
        Ok(self
            .held
            .iter()
            .find(|(t, data)| t == target && !data.is_empty())
            .map(|(_, data)| data.clone()))
    }
    async fn delete(
        &self,
        _target: &SecretTarget,
        _owner: &SecretOwner<'_>,
    ) -> Result<(), SecretStoreError> {
        Ok(())
    }
}

struct HeldStores(Arc<HeldStore>);

#[async_trait::async_trait]
impl SecretStoreFactory for HeldStores {
    async fn store_for(
        &self,
        _instance: &BoundInstance,
    ) -> Result<Arc<dyn SecretStore>, SecretStoreError> {
        Ok(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use api::setup_key::DEFAULT_KEY;
    use domain::model::{Group, Network, NetworkResource, NetworkRouter, SetupKey, SetupKeyType};

    use super::*;
    use crate::test_support::{World, account_settings, group, network, setup_key};

    fn seeded_key(world: &World, ephemeral: bool) -> (String, String) {
        let id = world.gateway.seed(
            Kind::SetupKey,
            Object::SetupKey(SetupKey {
                name: "ci".into(),
                key_type: SetupKeyType::Reusable,
                expires_in: None,
                never_expires: true,
                usage_limit: 0,
                ephemeral,
                allow_extra_dns_labels: false,
                auto_groups: vec![],
                revoked: false,
                prefix: Some("ABCDE****".into()),
                state: None,
            }),
        );
        (id, "ABCDE-0000-4000-8000-000000000000".into())
    }

    fn look(held: Held) -> Look {
        Look {
            target: SecretTarget {
                name: "ci".into(),
                ..Default::default()
            },
            key: DEFAULT_KEY.into(),
            held,
        }
    }

    async fn plan_key(world: &World, id: &str, held: Held, rotate: bool) -> Result<Plan, Failure> {
        let cr = setup_key("ci", serde_json::json!({}));
        plan(
            &cr,
            id,
            &world.env(),
            &[look(held)],
            Options { rotate },
            &mut Planned::default(),
        )
        .await
    }

    #[tokio::test]
    async fn a_group_is_bound_by_id_and_its_drift_reported() {
        let world = World::default();
        let id = world
            .gateway
            .seed(Kind::Group, Object::Group(Group { name: "old".into() }));
        let plan = plan(
            &group("devs"),
            &id,
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await
        .unwrap();
        assert_eq!(plan.seed["remoteId"], id.as_str());
        assert_eq!(plan.seed["instance"]["name"], "netbird");
        assert_eq!(plan.drift, ["displayName"]);
        assert_eq!(plan.writes, [format!("update group {id}")]);
        assert!(world.gateway.writes().is_empty(), "a plan writes nothing");
    }

    #[tokio::test]
    async fn a_missing_or_claimed_object_is_refused() {
        let world = World::default();
        let missing = plan(
            &group("devs"),
            "404",
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await;
        assert_eq!(missing.unwrap_err().reason, ReasonCode::RemoteError);

        let id = world.gateway.seed(
            Kind::Group,
            Object::Group(Group {
                name: "devs".into(),
            }),
        );
        world
            .cluster
            .add_claim("NetbirdGroup", &id, "NetbirdGroup/devs");
        let mine = plan(
            &group("devs"),
            &id,
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await;
        assert!(mine.unwrap().writes.is_empty(), "its own claim is a re-run");
        world
            .cluster
            .add_claim("NetbirdGroup", &id, "NetbirdGroup/other");
        let claimed = plan(
            &group("devs"),
            &id,
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await;
        assert_eq!(claimed.unwrap_err().reason, ReasonCode::RemoteObjectClaimed);
    }

    #[tokio::test]
    async fn a_setup_key_is_taken_over_without_rotation() {
        let world = World::default();
        let (id, value) = seeded_key(&world, false);
        let plan = plan_key(&world, &id, Held::Free(Some(value.clone())), false)
            .await
            .unwrap();
        assert!(plan.writes.is_empty(), "{:?}", plan.writes);
        assert_eq!(plan.claims.len(), 1);
        assert_eq!(plan.seed["keyExpiresIn"], 0);
        // Already this CR's: nothing to claim.
        let owned = plan_key(&world, &id, Held::Ours(Some(value)), false)
            .await
            .unwrap();
        assert!(owned.claims.is_empty());
    }

    #[tokio::test]
    async fn a_cr_its_namespace_may_not_have_is_refused() {
        let world = World::default();
        let (id, value) = seeded_key(&world, false);
        world
            .cluster
            .set_policies(vec![vec![api::namespace_policy::NamespaceRule {
                namespaces: vec!["vpn".into()],
                allowed_kinds: vec![api::namespace_policy::NamespacedKind::NetbirdRoute],
                allowed_groups: None,
                allowed_peers: None,
                effect: Default::default(),
            }]]);
        let refused = plan_key(&world, &id, Held::Free(Some(value)), false).await;
        assert_eq!(refused.unwrap_err().reason, ReasonCode::NamespaceNotAllowed);
    }

    #[tokio::test]
    async fn a_setup_key_value_that_cant_be_kept_is_refused() {
        let world = World::default();
        let (id, value) = seeded_key(&world, false);
        let other = Held::Free(Some("ZZZZZ-other".into()));
        let reason = |r: Result<Plan, Failure>| r.unwrap_err().reason;
        assert_eq!(
            reason(plan_key(&world, &id, other, false).await),
            ReasonCode::SetupKeyValueMismatch
        );
        assert_eq!(
            reason(plan_key(&world, &id, Held::Foreign("Terraform".into()), false).await),
            ReasonCode::RemoteObjectClaimed
        );
        assert_eq!(
            reason(plan_key(&world, &id, Held::Free(None), false).await),
            ReasonCode::SecretTargetFailed
        );
        // With --rotate, a lost value is re-issued by the operator (D26).
        let rotated = plan_key(&world, &id, Held::Free(None), true).await.unwrap();
        assert!(rotated.writes.contains(&"create setup key".to_string()));
        // An immutable field differs (D10): only a new key would fix it.
        let (ephemeral, _) = seeded_key(&world, true);
        assert_eq!(
            reason(plan_key(&world, &ephemeral, Held::Free(Some(value)), false).await),
            ReasonCode::DisruptiveUpdateRefused
        );
    }

    #[tokio::test]
    async fn a_network_matches_resources_by_name_and_routers_by_peers_then_order() {
        let world = World::default();
        world.cluster.add_group("lan", "g-lan");
        let net = world.gateway.seed(
            Kind::Network,
            Object::Network(Network {
                name: "home".into(),
                description: String::new(),
            }),
        );
        let resource = |name: &str| {
            Object::NetworkResource(NetworkResource {
                name: name.into(),
                description: String::new(),
                address: "192.168.1.10/32".into(),
                enabled: true,
                groups: vec!["g-lan".into()],
            })
        };
        let parts = Kind::NetworkResource {
            network: net.clone(),
        };
        let nas = world.gateway.seed(parts.clone(), resource("nas"));
        world.gateway.seed(parts, resource("legacy"));
        let router = |group: &str| {
            world.gateway.seed(
                Kind::NetworkRouter {
                    network: net.clone(),
                },
                Object::NetworkRouter(NetworkRouter {
                    peer: String::new(),
                    peer_groups: vec![group.into()],
                    metric: 9999,
                    masquerade: true,
                    enabled: true,
                }),
            )
        };
        // Listed first, but routing through `wan`: paired with `wan`.
        let wan = router("g-wan");
        let lan = router("g-lan");
        let spare = router("g-lan");
        world.cluster.add_group("wan", "g-wan");
        world.cluster.add_group("dmz", "g-dmz");
        let cr = network(
            "home",
            serde_json::json!({
                "resources": [{"name": "nas", "address": "192.168.1.10", "groups": [{"name": "lan"}]}],
                "routers": [
                    {"name": "dmz", "peerGroups": [{"name": "dmz"}]},
                    {"name": "wan", "peerGroups": [{"name": "wan"}]}
                ],
            }),
        );
        let plan = plan(
            &cr,
            &net,
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            plan.seed["resources"],
            serde_json::json!([{"name": "nas", "id": nas}])
        );
        assert_eq!(
            plan.seed["routers"],
            serde_json::json!([{"name": "dmz", "id": lan}, {"name": "wan", "id": wan}])
        );
        // `dmz` matched nothing: paired by order, rewritten on the first
        // reconcile; `spare` is left alone.
        assert_eq!(plan.writes.len(), 1, "{:?}", plan.writes);
        assert_eq!(plan.warnings.len(), 2, "{:?}", plan.warnings);
        assert!(plan.warnings[1].contains(&spare), "{:?}", plan.warnings);
    }

    #[tokio::test]
    async fn an_identity_providers_secret_is_sent_again_once() {
        let world = World::default();
        world.cluster.put_secret("auth/idp/id", "netbird");
        world.cluster.put_secret("auth/idp/secret", "s3cr3t");
        let id = world.gateway.seed(
            Kind::IdentityProvider,
            Object::IdentityProvider(domain::model::IdentityProvider {
                idp_type: "oidc".into(),
                name: "sso".into(),
                issuer: "https://sso.example.com".into(),
                client_id: "netbird".into(),
                client_secret: None,
            }),
        );
        let cr = crate::test_support::identity_provider("sso");
        let plan = plan(
            &cr,
            &id,
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await
        .unwrap();
        // NetBird never returns the secret: the first reconcile sends it.
        assert_eq!(plan.drift, ["clientSecret"]);
        assert_eq!(plan.writes, [format!("update identity provider {id}")]);
    }

    #[tokio::test]
    async fn account_settings_bind_to_the_account_id() {
        let world = World::default();
        let cr = account_settings("main", serde_json::json!({"lazyConnection": true}));
        let wrong = plan(
            &cr,
            "other",
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await;
        assert_eq!(wrong.unwrap_err().reason, ReasonCode::RemoteError);
        let plan = plan(
            &cr,
            "account",
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await
        .unwrap();
        assert_eq!(plan.drift, ["lazyConnection"]);
        assert_eq!(
            world.gateway.account_settings().lazy_connection_enabled,
            None
        );
    }

    #[tokio::test]
    async fn a_group_planned_earlier_in_the_run_is_referenced_by_its_id() {
        let world = World::default();
        let group_id = world.gateway.seed(
            Kind::Group,
            Object::Group(Group {
                name: "devs".into(),
            }),
        );
        let (key_id, value) = seeded_key(&world, false);
        world.gateway.edit(&key_id, |o| {
            if let Object::SetupKey(k) = o {
                k.auto_groups = vec![group_id.clone()];
            }
        });
        let mut planned = Planned::default();
        let env = world.env();
        plan(
            &group("devs"),
            &group_id,
            &env,
            &[],
            Options::default(),
            &mut planned,
        )
        .await
        .unwrap();
        let cr = setup_key("ci", serde_json::json!({"autoGroups": [{"name": "devs"}]}));
        let looks = [look(Held::Free(Some(value)))];
        let plan = plan(&cr, &key_id, &env, &looks, Options::default(), &mut planned)
            .await
            .unwrap();
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        assert!(plan.drift.is_empty(), "{:?}", plan.drift);
    }

    #[test]
    fn the_annotation_carries_the_id() {
        let meta = |v: &str| ObjectMeta {
            annotations: Some(BTreeMap::from([(
                "netbird.weebo.io/import-pending".to_string(),
                v.to_string(),
            )])),
            ..Default::default()
        };
        assert_eq!(pending_id(&meta(" d3k ")), Some("d3k"));
        assert_eq!(pending_id(&meta("true")), None);
        assert_eq!(pending_id(&meta("")), None);
    }

    #[tokio::test]
    async fn a_reconcile_that_would_fail_is_a_warning_not_a_refusal() {
        let world = World::default();
        let cr = account_settings(
            "main",
            serde_json::json!({"dns": {"disabledManagementGroups": [{"name": "absent"}]}}),
        );
        let plan = plan(
            &cr,
            "account",
            &world.env(),
            &[],
            Options::default(),
            &mut Planned::default(),
        )
        .await
        .unwrap();
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("will fail until fixed: ReferenceNotReady")),
            "{:?}",
            plan.warnings
        );
    }

    #[tokio::test]
    async fn the_dry_run_reads_through_and_records_writes() {
        let world = World::default();
        world.gateway.add_peer("p1", "gw");
        let id = world
            .gateway
            .seed(Kind::Group, Object::Group(Group { name: "g".into() }));
        let dry = DryRun {
            inner: &world.gateway,
            writes: Mutex::default(),
        };
        assert!(dry.version().await.is_ok());
        assert!(dry.read(&Kind::Group, &id).await.unwrap().is_some());
        assert_eq!(
            dry.ids(&Kind::Group).await.unwrap(),
            std::slice::from_ref(&id)
        );
        assert_eq!(dry.groups().await.unwrap().len(), 1);
        assert_eq!(dry.peers().await.unwrap()[0].id, "p1");
        let (account, settings) = dry.account().await.unwrap();
        assert!(dry.dns_disabled_groups().await.unwrap().is_empty());
        assert_eq!(dry.service_user("nobody").await.unwrap(), None);
        assert!(dry.tokens("u").await.unwrap().is_empty());

        let group = Object::Group(Group { name: "h".into() });
        assert_eq!(
            dry.create(&Kind::Group, &group).await.unwrap().id,
            "dry-run"
        );
        dry.update(&Kind::Group, &id, &group).await.unwrap();
        dry.delete(&Kind::Group, &id).await.unwrap();
        dry.update_account(&account, &settings).await.unwrap();
        dry.set_dns_disabled_groups(&[]).await.unwrap();
        assert!(dry.create_token("u", "t", 30).await.is_err());
        assert!(dry.delete_token("u", "t").await.is_err());
        assert_eq!(
            dry.writes.into_inner().unwrap(),
            [
                "create group".to_string(),
                format!("update group {id}"),
                format!("delete group {id}"),
                "update account".into(),
                "update dns settings".into(),
            ]
        );
        assert!(world.gateway.writes().is_empty(), "nothing reached NetBird");
        assert!(world.gateway.object(&id).is_some());
    }

    #[tokio::test]
    async fn the_import_cluster_and_store_write_nothing() {
        let world = World::default();
        world.cluster.put_secret("ns/s/k", "v");
        world
            .cluster
            .add_claim("NetbirdGroup", "g-1", "NetbirdGroup/a");
        world.cluster.set_instance_ready(false);
        let planned = Planned::default();
        let cluster = Importing {
            inner: &world.cluster,
            planned: &planned,
        };
        let secret: api::common::SecretKeyRef =
            serde_json::from_value(serde_json::json!({"namespace": "ns", "name": "s", "key": "k"}))
                .unwrap();
        assert_eq!(
            cluster.secret_value(&secret).await.unwrap().as_deref(),
            Some("v")
        );
        assert!(cluster.write_secret_value(&secret, "w").await.is_err());
        assert_eq!(world.cluster.secret("ns/s/k").as_deref(), Some("v"));
        assert_eq!(
            cluster
                .claimants("NetbirdGroup", "g-1", &world.instance)
                .await
                .unwrap(),
            ["NetbirdGroup/a"]
        );
        let settings = cluster.instance_settings(&world.instance).await.unwrap();
        assert!(settings.unwrap().ready, "the instance counts as ready");

        let target = look(Held::Free(None)).target;
        let store = HeldStore {
            default_backend: api::common::SecretStoreBackend::Kubernetes,
            held: vec![(target.clone(), BTreeMap::from([("k".into(), "v".into())]))],
        };
        let owner = SecretOwner {
            kind: "NetbirdSetupKey",
            namespace: Some("vpn"),
            name: "ci",
            formerly: None,
        };
        assert!(store.exists(&target, &owner).await.unwrap());
        store
            .write(&target, &owner, &BTreeMap::new())
            .await
            .unwrap();
        store.delete(&target, &owner).await.unwrap();
        assert!(store.exists(&target, &owner).await.unwrap(), "still held");
    }
}
