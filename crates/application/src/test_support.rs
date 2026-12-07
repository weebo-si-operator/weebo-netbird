//! In-memory ports for use-case and controller tests (exposed to other
//! crates by the `test-support` feature): a NetBird server, the cluster,
//! the secret stores.

// A test double, only built for tests (`cfg(test)` or the `test-support`
// feature): a poisoned lock fails the test.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test double: a panic is a failed test"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use api::common::{SecretKeyRef, SecretStoreBackend};
use api::namespace_policy::NamespaceRule;
use domain::model::{AccountSettings, Kind, Object, ResourceRef};
use weebo_kit_application::test_support::FakeSecretStore;

use crate::ports::{
    BoundInstance, ClusterError, ClusterReader, Created, GatewayError, InstanceSettings, Named,
    NewToken, PolicySource, RefState, RemoteGateway, SecretStore, SecretStoreError,
    SecretStoreFactory, Token,
};
use crate::use_cases::Env;

/// The "now" the fake stamps tokens with.
pub const NOW: i64 = 1_800_000_000;

/// A NetBird server: objects by id (`"1"`, `"2"`… in creation order).
/// Every write is recorded ([`FakeGateway::writes`]): a reconcile with
/// nothing to change must leave it empty.
pub struct FakeGateway {
    objects: Mutex<BTreeMap<String, (Kind, Object)>>,
    key_values: Mutex<BTreeMap<String, String>>,
    next_id: Mutex<u64>,
    failure: Mutex<Option<GatewayError>>,
    fail_deletes: Mutex<bool>,
    lose_answers: Mutex<bool>,
    writes: Mutex<Vec<String>>,
    version: Mutex<String>,
    tokens: Mutex<BTreeMap<String, Token>>,
    account: Mutex<AccountSettings>,
    dns_groups: Mutex<Vec<String>>,
    peers: Mutex<Vec<Named>>,
    posture_checks: Mutex<Vec<Named>>,
}

impl Default for FakeGateway {
    fn default() -> Self {
        Self {
            objects: Mutex::default(),
            key_values: Mutex::default(),
            next_id: Mutex::default(),
            failure: Mutex::default(),
            fail_deletes: Mutex::default(),
            lose_answers: Mutex::default(),
            writes: Mutex::default(),
            version: Mutex::new("0.84.1".into()),
            tokens: Mutex::default(),
            account: Mutex::default(),
            dns_groups: Mutex::default(),
            peers: Mutex::default(),
            posture_checks: Mutex::default(),
        }
    }
}

impl FakeGateway {
    /// Every call fails with `failure` until it is set back to `None`.
    pub fn fail_with(&self, failure: Option<GatewayError>) {
        *self.failure.lock().unwrap() = failure;
    }

    /// Every delete fails (a 5xx) until set back to `false`.
    pub fn fail_deletes(&self, fail: bool) {
        *self.fail_deletes.lock().unwrap() = fail;
    }

    /// Creations are committed but answer `Unavailable` (the answer lost)
    /// until set back to `false`.
    pub fn lose_answers(&self, lose: bool) {
        *self.lose_answers.lock().unwrap() = lose;
    }

    pub fn set_version(&self, version: &str) {
        *self.version.lock().unwrap() = version.into();
    }

    pub fn object(&self, id: &str) -> Option<Object> {
        self.objects.lock().unwrap().get(id).map(|(_, o)| o.clone())
    }

    /// The value a setup key was created with, or an IdP's client secret.
    pub fn key_value(&self, id: &str) -> Option<String> {
        self.key_values.lock().unwrap().get(id).cloned()
    }

    /// Adds an object behind the operator's back; returns its id.
    pub fn seed(&self, kind: Kind, object: Object) -> String {
        let id = self.new_id();
        self.objects
            .lock()
            .unwrap()
            .insert(id.clone(), (kind, object));
        id
    }

    /// Changes the object `id` behind the operator's back (a drift).
    pub fn edit(&self, id: &str, edit: impl FnOnce(&mut Object)) {
        if let Some((_, object)) = self.objects.lock().unwrap().get_mut(id) {
            edit(object);
        }
    }

    pub fn add_peer(&self, id: &str, name: &str) {
        self.peers.lock().unwrap().push(Named {
            id: id.into(),
            name: name.into(),
        });
    }

    pub fn add_posture_check(&self, id: &str, name: &str) {
        self.posture_checks.lock().unwrap().push(Named {
            id: id.into(),
            name: name.into(),
        });
    }

    /// `expires_at`: `None` for a date NetBird sent that didn't parse.
    pub fn seed_token(&self, id: &str, expires_at: impl Into<Option<i64>>, last_used: Option<i64>) {
        self.tokens.lock().unwrap().insert(
            id.into(),
            Token {
                id: id.into(),
                name: "seeded".into(),
                expires_at: expires_at.into(),
                last_used,
            },
        );
    }

    pub fn token_ids(&self) -> Vec<String> {
        self.tokens.lock().unwrap().keys().cloned().collect()
    }

    pub fn account_settings(&self) -> AccountSettings {
        self.account.lock().unwrap().clone()
    }

    /// The writes received, oldest first: `create group`, `update group 3`…
    pub fn writes(&self) -> Vec<String> {
        self.writes.lock().unwrap().clone()
    }

    pub fn clear_writes(&self) {
        self.writes.lock().unwrap().clear();
    }

    fn check(&self) -> Result<(), GatewayError> {
        match self.failure.lock().unwrap().clone() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn new_id(&self) -> String {
        let mut next = self.next_id.lock().unwrap();
        *next += 1;
        next.to_string()
    }

    fn wrote(&self, what: String) {
        self.writes.lock().unwrap().push(what);
    }
}

/// What NetBird reads back of a written object.
fn stored(object: &Object) -> Object {
    match object {
        Object::IdentityProvider(idp) => {
            let mut idp = idp.clone();
            idp.client_secret = None;
            Object::IdentityProvider(idp)
        }
        Object::SetupKey(key) => {
            let mut key = key.clone();
            key.expires_in = None;
            Object::SetupKey(key)
        }
        // Posture checks always read back, `[]` when none.
        Object::Policy(policy) => {
            let mut policy = policy.clone();
            policy.source_posture_checks.get_or_insert_default();
            Object::Policy(policy)
        }
        other => other.clone(),
    }
}

#[async_trait::async_trait]
impl RemoteGateway for FakeGateway {
    async fn version(&self) -> Result<String, GatewayError> {
        self.check()?;
        Ok(self.version.lock().unwrap().clone())
    }

    async fn read(&self, kind: &Kind, id: &str) -> Result<Option<Object>, GatewayError> {
        self.check()?;
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(id)
            .filter(|(k, _)| k == kind)
            .map(|(_, o)| o.clone()))
    }

    async fn ids(&self, kind: &Kind) -> Result<Vec<String>, GatewayError> {
        self.check()?;
        let objects = self.objects.lock().unwrap();
        let mut ids: Vec<String> = objects
            .iter()
            .filter(|(_, (k, _))| k == kind)
            .map(|(id, _)| id.clone())
            .collect();
        // Creation order, as NetBird lists them.
        ids.sort_by_key(|id| id.parse::<u64>().unwrap_or(u64::MAX));
        Ok(ids)
    }

    async fn named(&self, kind: &Kind) -> Result<Vec<Named>, GatewayError> {
        let ids = self.ids(kind).await?;
        let objects = self.objects.lock().unwrap();
        Ok(ids
            .into_iter()
            .filter_map(|id| {
                let name = objects.get(&id)?.1.name()?.to_string();
                Some(Named { id, name })
            })
            .collect())
    }

    async fn create(&self, kind: &Kind, object: &Object) -> Result<Created, GatewayError> {
        self.check()?;
        if let Object::Group(g) = object {
            let taken = self
                .objects
                .lock()
                .unwrap()
                .values()
                .any(|(_, o)| matches!(o, Object::Group(other) if other.name == g.name));
            if taken {
                return Err(GatewayError::Conflict(format!(
                    "group with name {} already exists",
                    g.name
                )));
            }
        }
        let id = self.new_id();
        // Held but never read back: `key_value` shows it.
        if let Object::IdentityProvider(idp) = object
            && let Some(secret) = &idp.client_secret
        {
            self.key_values
                .lock()
                .unwrap()
                .insert(id.clone(), secret.clone());
        }
        let mut object = stored(object);
        let mut secret = None;
        if let Object::SetupKey(key) = &mut object {
            let value = format!("K{id:0>4}-0000-4000-8000-000000000000");
            key.prefix = Some(format!("{}****", &value[..5]));
            self.key_values
                .lock()
                .unwrap()
                .insert(id.clone(), value.clone());
            secret = Some(value);
        }
        self.objects
            .lock()
            .unwrap()
            .insert(id.clone(), (kind.clone(), object));
        self.wrote(format!("create {}", kind.name()));
        if *self.lose_answers.lock().unwrap() {
            return Err(GatewayError::Unavailable("timed out".into()));
        }
        Ok(Created { id, secret })
    }

    async fn update(&self, kind: &Kind, id: &str, object: &Object) -> Result<(), GatewayError> {
        self.check()?;
        {
            let mut objects = self.objects.lock().unwrap();
            let Some((_, current)) = objects.get_mut(id) else {
                return Err(GatewayError::NotFound(id.into()));
            };
            match (current, object) {
                // Only these two fields of a setup key can be updated.
                (Object::SetupKey(current), Object::SetupKey(new)) => {
                    current.auto_groups.clone_from(&new.auto_groups);
                    current.revoked = new.revoked;
                }
                // Posture checks not owned: kept.
                (Object::Policy(current), Object::Policy(new)) => {
                    let checks = new
                        .source_posture_checks
                        .clone()
                        .or_else(|| current.source_posture_checks.take());
                    *current = new.clone();
                    current.source_posture_checks = checks;
                }
                (current, new) => *current = stored(new),
            }
        }
        self.wrote(format!("update {} {id}", kind.name()));
        Ok(())
    }

    async fn delete(&self, kind: &Kind, id: &str) -> Result<(), GatewayError> {
        self.check()?;
        if *self.fail_deletes.lock().unwrap() {
            return Err(GatewayError::Unavailable("delete refused".into()));
        }
        {
            let mut objects = self.objects.lock().unwrap();
            if objects.remove(id).is_none() {
                return Err(GatewayError::NotFound(id.into()));
            }
            // Deleting a network deletes its resources and routers.
            if *kind == Kind::Network {
                objects.retain(|_, (k, _)| {
                    !matches!(k, Kind::NetworkResource { network } | Kind::NetworkRouter { network } if network == id)
                });
            }
        }
        self.wrote(format!("delete {} {id}", kind.name()));
        Ok(())
    }

    async fn groups(&self) -> Result<Vec<Named>, GatewayError> {
        self.check()?;
        Ok(self
            .objects
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, (_, o))| match o {
                Object::Group(g) => Some(Named {
                    id: id.clone(),
                    name: g.name.clone(),
                }),
                _ => None,
            })
            .collect())
    }

    async fn peers(&self) -> Result<Vec<Named>, GatewayError> {
        self.check()?;
        Ok(self.peers.lock().unwrap().clone())
    }

    async fn posture_checks(&self) -> Result<Vec<Named>, GatewayError> {
        self.check()?;
        Ok(self.posture_checks.lock().unwrap().clone())
    }

    async fn account(&self) -> Result<(String, AccountSettings), GatewayError> {
        self.check()?;
        Ok(("account".into(), self.account.lock().unwrap().clone()))
    }

    async fn update_account(
        &self,
        _id: &str,
        settings: &AccountSettings,
    ) -> Result<(), GatewayError> {
        self.check()?;
        {
            let mut account = self.account.lock().unwrap();
            macro_rules! merge {
                ($($f:ident),*) => { $( if settings.$f.is_some() { account.$f.clone_from(&settings.$f); } )* };
            }
            merge!(
                network_range,
                dns_domain,
                peer_login_expiration_enabled,
                peer_login_expiration,
                peer_inactivity_expiration_enabled,
                peer_inactivity_expiration,
                jwt_groups_enabled,
                jwt_groups_claim_name,
                jwt_allow_groups,
                groups_propagation_enabled,
                lazy_connection_enabled,
                auto_update_version,
                regular_users_view_blocked,
                routing_peer_dns_resolution_enabled
            );
        }
        self.wrote("update account".into());
        Ok(())
    }

    async fn dns_disabled_groups(&self) -> Result<Vec<String>, GatewayError> {
        self.check()?;
        Ok(self.dns_groups.lock().unwrap().clone())
    }

    async fn set_dns_disabled_groups(&self, groups: &[String]) -> Result<(), GatewayError> {
        self.check()?;
        *self.dns_groups.lock().unwrap() = groups.to_vec();
        self.wrote("update dns".into());
        Ok(())
    }

    async fn service_user(&self, name: &str) -> Result<Option<String>, GatewayError> {
        self.check()?;
        Ok((name == "weebo-netbird-operator").then(|| "svc".to_string()))
    }

    async fn tokens(&self, _user: &str) -> Result<Vec<Token>, GatewayError> {
        self.check()?;
        Ok(self.tokens.lock().unwrap().values().cloned().collect())
    }

    async fn create_token(
        &self,
        _user: &str,
        name: &str,
        days: u32,
    ) -> Result<NewToken, GatewayError> {
        self.check()?;
        let id = format!("new{}", self.new_id());
        let token = Token {
            id: id.clone(),
            name: name.into(),
            expires_at: Some(NOW + i64::from(days) * 86400),
            last_used: None,
        };
        self.tokens
            .lock()
            .unwrap()
            .insert(id.clone(), token.clone());
        Ok(NewToken {
            token,
            plain: format!("nbp_{id}"),
        })
    }

    async fn delete_token(&self, _user: &str, id: &str) -> Result<(), GatewayError> {
        self.check()?;
        match self.tokens.lock().unwrap().remove(id) {
            Some(_) => Ok(()),
            None => Err(GatewayError::NotFound(id.into())),
        }
    }
}

/// The cluster: `NetbirdGroup`s and `NetbirdNetwork`s by name, Secrets
/// keyed `<namespace>/<name>/<key>`, the namespace policies.
pub struct FakeCluster {
    groups: Mutex<BTreeMap<String, RefState>>,
    networks: Mutex<BTreeMap<(String, String), RefState>>,
    account_settings: Mutex<Vec<String>>,
    instance_ready: Mutex<bool>,
    secrets: Mutex<BTreeMap<String, String>>,
    fail_writes: Mutex<bool>,
    revert_writes: Mutex<bool>,
    /// Writes applied, then answered with an error (a lost answer).
    lose_write_answers: Mutex<bool>,
    secret_manager: Mutex<Option<String>>,
    policies: Mutex<Vec<Vec<NamespaceRule>>>,
    /// `(kind, remote id)` → the CRs claiming it.
    claims: Mutex<BTreeMap<(String, String), Vec<String>>>,
    /// `(namespace, network, policy, resource)`: a `NetbirdPolicy` naming
    /// a network resource.
    resource_users: Mutex<Vec<[String; 4]>>,
    /// NetBird policy name → the `NetbirdPolicy`s giving it.
    policy_names: Mutex<BTreeMap<String, Vec<String>>>,
}

impl Default for FakeCluster {
    fn default() -> Self {
        Self {
            groups: Mutex::default(),
            networks: Mutex::default(),
            account_settings: Mutex::default(),
            instance_ready: Mutex::new(true),
            secrets: Mutex::default(),
            fail_writes: Mutex::default(),
            revert_writes: Mutex::default(),
            lose_write_answers: Mutex::default(),
            secret_manager: Mutex::default(),
            policies: Mutex::default(),
            claims: Mutex::default(),
            resource_users: Mutex::default(),
            policy_names: Mutex::default(),
        }
    }
}

impl FakeCluster {
    /// A `Ready` `NetbirdGroup` `name` on the default instance.
    pub fn add_group(&self, name: &str, remote_id: &str) {
        self.add_named_group(name, name, remote_id);
    }

    /// [`Self::add_group`] with a `displayName`.
    pub fn add_named_group(&self, name: &str, display_name: &str, remote_id: &str) {
        self.groups.lock().unwrap().insert(
            name.into(),
            RefState {
                remote_id: Some(remote_id.into()),
                ready: true,
                instance: Some(instance()),
                resources: BTreeMap::new(),
                remote_name: Some(display_name.into()),
            },
        );
    }

    /// A `Ready` `NetbirdNetwork` with its resources (`name`, id, type).
    pub fn add_network(&self, namespace: &str, name: &str, resources: &[(&str, &str, &str)]) {
        self.networks.lock().unwrap().insert(
            (namespace.into(), name.into()),
            RefState {
                remote_id: Some(format!("net-{name}")),
                ready: true,
                instance: Some(instance()),
                remote_name: None,
                resources: resources
                    .iter()
                    .map(|(n, id, kind)| {
                        (
                            (*n).to_string(),
                            ResourceRef {
                                id: (*id).into(),
                                kind: (*kind).into(),
                            },
                        )
                    })
                    .collect(),
            },
        );
    }

    pub fn set_instance_ready(&self, ready: bool) {
        *self.instance_ready.lock().unwrap() = ready;
    }

    /// The `NetbirdAccountSettings` on the instance, oldest first (empty
    /// by default).
    pub fn set_account_settings(&self, names: Vec<String>) {
        *self.account_settings.lock().unwrap() = names;
    }

    pub fn put_secret(&self, key: &str, value: &str) {
        self.secrets
            .lock()
            .unwrap()
            .insert(key.into(), value.into());
    }

    pub fn secret(&self, key: &str) -> Option<String> {
        self.secrets.lock().unwrap().get(key).cloned()
    }

    /// What `secret_manager` reports for every Secret.
    pub fn set_secret_manager(&self, manager: Option<&str>) {
        *self.secret_manager.lock().unwrap() = manager.map(str::to_string);
    }

    /// Every write to `key` is undone at once (a GitOps controller putting
    /// its value back).
    pub fn revert_writes(&self, revert: bool) {
        *self.revert_writes.lock().unwrap() = revert;
    }

    pub fn lose_write_answers(&self, lose: bool) {
        *self.lose_write_answers.lock().unwrap() = lose;
    }

    pub fn fail_writes(&self, fail: bool) {
        *self.fail_writes.lock().unwrap() = fail;
    }

    /// The CR `owner` (`Kind/ns/name`) records `remote_id` of `kind`.
    /// A `NetbirdPolicy` (`NetbirdPolicy/<namespace>/<name>`) naming its
    /// NetBird policy `name`.
    pub fn add_policy_name(&self, name: &str, cr: &str) {
        self.policy_names
            .lock()
            .unwrap()
            .entry(name.into())
            .or_default()
            .push(cr.into());
    }

    pub fn add_claim(&self, kind: &str, remote_id: &str, owner: &str) {
        self.claims
            .lock()
            .unwrap()
            .entry((kind.into(), remote_id.into()))
            .or_default()
            .push(owner.into());
    }

    /// The `NetbirdPolicy` `policy` of `namespace` names `resource` of
    /// the network `network`.
    pub fn add_resource_user(&self, namespace: &str, network: &str, policy: &str, resource: &str) {
        self.resource_users
            .lock()
            .unwrap()
            .push([namespace, network, policy, resource].map(str::to_string));
    }

    pub fn set_policies(&self, policies: Vec<Vec<NamespaceRule>>) {
        *self.policies.lock().unwrap() = policies;
    }
}

fn secret_key(secret: &SecretKeyRef) -> String {
    format!("{}/{}/{}", secret.namespace, secret.name, secret.key)
}

#[async_trait::async_trait]
impl ClusterReader for FakeCluster {
    async fn group(&self, name: &str) -> Result<Option<RefState>, ClusterError> {
        Ok(self.groups.lock().unwrap().get(name).cloned())
    }

    async fn network(&self, namespace: &str, name: &str) -> Result<Option<RefState>, ClusterError> {
        Ok(self
            .networks
            .lock()
            .unwrap()
            .get(&(namespace.to_string(), name.to_string()))
            .cloned())
    }

    async fn network_resource_users(
        &self,
        namespace: &str,
        network: &str,
    ) -> Result<Vec<(String, String)>, ClusterError> {
        Ok(self
            .resource_users
            .lock()
            .unwrap()
            .iter()
            .filter(|[ns, net, ..]| ns == namespace && net == network)
            .map(|[.., policy, resource]| (policy.clone(), resource.clone()))
            .collect())
    }

    async fn account_settings_on(
        &self,
        _instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        Ok(self.account_settings.lock().unwrap().clone())
    }

    async fn instance_settings(
        &self,
        _instance: &BoundInstance,
    ) -> Result<Option<InstanceSettings>, ClusterError> {
        Ok(Some(InstanceSettings {
            ready: *self.instance_ready.lock().unwrap(),
            default_backend: SecretStoreBackend::Kubernetes,
            vault: None,
        }))
    }

    async fn claimants(
        &self,
        kind: &str,
        remote_id: &str,
        _instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        Ok(self
            .claims
            .lock()
            .unwrap()
            .get(&(kind.to_string(), remote_id.to_string()))
            .cloned()
            .unwrap_or_default())
    }

    /// From the groups added (`add_named_group`).
    async fn groups_named(
        &self,
        name: &str,
        _instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        Ok(self
            .groups
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, g)| g.remote_name.as_deref() == Some(name))
            .map(|(cr, _)| format!("NetbirdGroup/{cr}"))
            .collect())
    }

    async fn policies_named(
        &self,
        name: &str,
        _instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        Ok(self
            .policy_names
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default())
    }

    async fn secret_value(&self, secret: &SecretKeyRef) -> Result<Option<String>, ClusterError> {
        Ok(self.secret(&secret_key(secret)))
    }

    async fn secret_manager(&self, _secret: &SecretKeyRef) -> Result<Option<String>, ClusterError> {
        Ok(self.secret_manager.lock().unwrap().clone())
    }

    async fn write_secret_value(
        &self,
        secret: &SecretKeyRef,
        value: &str,
    ) -> Result<(), ClusterError> {
        if *self.fail_writes.lock().unwrap() {
            return Err(ClusterError("write refused".into()));
        }
        if *self.revert_writes.lock().unwrap() {
            return Ok(());
        }
        self.put_secret(&secret_key(secret), value);
        if *self.lose_write_answers.lock().unwrap() {
            return Err(ClusterError("connection reset".into()));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl PolicySource<NamespaceRule> for FakeCluster {
    async fn policies(&self) -> Result<Vec<Vec<NamespaceRule>>, ClusterError> {
        Ok(self.policies.lock().unwrap().clone())
    }
}

/// The kit's in-memory store, as every port the use-cases read it through.
#[derive(Default, Clone)]
pub struct FakeStores(pub Arc<FakeSecretStore>);

#[async_trait::async_trait]
impl SecretStoreFactory for FakeStores {
    async fn store_for(
        &self,
        _instance: &BoundInstance,
    ) -> Result<Arc<dyn SecretStore>, SecretStoreError> {
        Ok(self.0.clone())
    }
}

/// The instance every fake CR is bound to.
pub fn instance() -> BoundInstance {
    BoundInstance::cluster("netbird")
}

/// Everything a reconcile reaches, in memory.
pub struct World {
    pub gateway: FakeGateway,
    pub cluster: FakeCluster,
    pub stores: FakeStores,
    pub store: Arc<FakeSecretStore>,
    pub instance: BoundInstance,
    pub status: FakeStatus,
}

impl Default for World {
    fn default() -> Self {
        let stores = FakeStores::default();
        Self {
            gateway: FakeGateway::default(),
            cluster: FakeCluster::default(),
            store: stores.0.clone(),
            stores,
            instance: instance(),
            status: FakeStatus::default(),
        }
    }
}

impl World {
    pub fn env(&self) -> Env<'_> {
        Env {
            gateway: &self.gateway,
            cluster: &self.cluster,
            policies: &self.cluster,
            stores: &self.stores,
            instance: &self.instance,
            status: &self.status,
        }
    }
}

/// The status fields recorded before the reconcile ended, in order.
#[derive(Default)]
pub struct FakeStatus(pub std::sync::Mutex<Vec<serde_json::Value>>);

#[async_trait::async_trait]
impl crate::ports::StatusRecorder for FakeStatus {
    async fn record(&self, fields: serde_json::Value) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(fields);
        Ok(())
    }
}

fn cr<T: serde::de::DeserializeOwned>(
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    spec: serde_json::Value,
) -> T {
    let mut metadata = serde_json::json!({ "name": name });
    if let Some(ns) = namespace {
        metadata["namespace"] = ns.into();
    }
    serde_json::from_value(serde_json::json!({
        "apiVersion": "netbird.weebo.io/v1alpha1",
        "kind": kind,
        "metadata": metadata,
        "spec": spec,
    }))
    .expect("a valid CR")
}

pub fn group(name: &str) -> api::group::NetbirdGroup {
    cr("NetbirdGroup", None, name, serde_json::json!({}))
}

pub fn account_settings(
    name: &str,
    spec: serde_json::Value,
) -> api::account_settings::NetbirdAccountSettings {
    cr("NetbirdAccountSettings", None, name, spec)
}

/// Reads its client id and secret from `auth/idp` (`id`, `secret`).
pub fn identity_provider(name: &str) -> api::identity_provider::NetbirdIdentityProvider {
    cr(
        "NetbirdIdentityProvider",
        None,
        name,
        serde_json::json!({
            "type": "oidc",
            "issuer": "https://sso.example.com",
            "clientIdSecretRef": {"namespace": "auth", "name": "idp", "key": "id"},
            "clientSecretRef": {"namespace": "auth", "name": "idp", "key": "secret"},
        }),
    )
}

/// In namespace `vpn`.
pub fn setup_key(name: &str, spec: serde_json::Value) -> api::setup_key::NetbirdSetupKey {
    cr("NetbirdSetupKey", Some("vpn"), name, spec)
}

/// In namespace `vpn`.
pub fn network(name: &str, spec: serde_json::Value) -> api::network::NetbirdNetwork {
    cr("NetbirdNetwork", Some("vpn"), name, spec)
}

/// In namespace `vpn`.
pub fn policy(name: &str, spec: serde_json::Value) -> api::policy::NetbirdPolicy {
    cr("NetbirdPolicy", Some("vpn"), name, spec)
}

/// In namespace `vpn`.
pub fn route(name: &str, spec: serde_json::Value) -> api::route::NetbirdRoute {
    cr("NetbirdRoute", Some("vpn"), name, spec)
}

/// In namespace `vpn`.
pub fn nameserver_group(
    name: &str,
    spec: serde_json::Value,
) -> api::nameserver_group::NetbirdNameserverGroup {
    cr("NetbirdNameserverGroup", Some("vpn"), name, spec)
}
