//! Port traits: what the use-cases need from the outside world. One
//! [`RemoteGateway`] per instance (`NetbirdInstance` or
//! `NetbirdLocalInstance`), produced on demand by the [`GatewayFactory`];
//! which instance a CR lives on is the kit's [`InstanceDirectory`]; what
//! the other CRs say, the [`ClusterReader`].

use std::collections::BTreeMap;
use std::sync::Arc;

use api::common::{SecretKeyRef, SecretStoreBackend, VaultPathGrant};
use api::namespace_policy::NamespaceRule;
use domain::error::ReasonCode;
use domain::model::{AccountSettings, Kind, Object, ResourceRef};
pub use weebo_kit_application::instances::{
    BoundInstance, InstanceDirectory, InstanceError, ResolveError,
};
pub use weebo_kit_application::ports::{
    ClusterError, PolicySource, SecretOwner, SecretStore, SecretStoreError, SecretStoreFactory,
};

/// A failed call to NetBird.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    /// No answer: network error, timeout, 502/503/504.
    #[error("NetBird unreachable: {0}")]
    Unavailable(String),
    /// 401/403: the token was refused.
    #[error("NetBird refused the token: {0}")]
    Rejected(String),
    /// 429.
    #[error("NetBird rate limit: {0}")]
    RateLimited(String),
    #[error("not found in NetBird: {0}")]
    NotFound(String),
    /// 409: a name NetBird keeps unique is taken.
    #[error("{0}")]
    Conflict(String),
    /// 400/422: NetBird refused the request; its message says why.
    #[error("NetBird refused: {0}")]
    Refused(String),
    /// Any other unexpected answer.
    #[error("NetBird API error: {0}")]
    Api(String),
}

impl GatewayError {
    pub fn reason(&self) -> ReasonCode {
        match self {
            GatewayError::Unavailable(_) => ReasonCode::NetbirdUnavailable,
            GatewayError::Rejected(_) => ReasonCode::TokenRejected,
            GatewayError::RateLimited(_) => ReasonCode::RateLimited,
            GatewayError::Conflict(_) => ReasonCode::NetbirdObjectAlreadyExists,
            GatewayError::NotFound(_) | GatewayError::Refused(_) | GatewayError::Api(_) => {
                ReasonCode::RemoteError
            }
        }
    }
}

/// A NetBird object known by id and name (a group, a peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub id: String,
    pub name: String,
}

/// What a creation returned: the new id, and the value NetBird shows only
/// once (a setup key's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub id: String,
    pub secret: Option<String>,
}

/// A personal access token of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub name: String,
    /// Unix seconds; `None` when NetBird's date doesn't parse.
    pub expires_at: Option<i64>,
    /// Unix seconds; stamped by every request made with the token.
    pub last_used: Option<i64>,
}

/// A token just created: its value is shown this once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewToken {
    pub token: Token,
    pub plain: String,
}

/// Talks to one NetBird instance.
///
/// `#[async_trait]` rather than native `async fn` in trait: it is used as
/// `dyn RemoteGateway`, and native async-fn-in-traits are not
/// `dyn`-compatible.
#[async_trait::async_trait]
pub trait RemoteGateway: Send + Sync {
    /// `GET /api/instance/version`: the management version.
    async fn version(&self) -> Result<String, GatewayError>;
    /// The object `id` of `kind`, `None` when there is none.
    async fn read(&self, kind: &Kind, id: &str) -> Result<Option<Object>, GatewayError>;
    /// The ids of every object of `kind` (the importer matches a network's
    /// resources and routers with them).
    async fn ids(&self, kind: &Kind) -> Result<Vec<String>, GatewayError>;
    /// Every object of `kind` with its name, for the kinds that have one
    /// (names NetBird doesn't keep unique: policies…).
    async fn named(&self, kind: &Kind) -> Result<Vec<Named>, GatewayError>;
    async fn create(&self, kind: &Kind, object: &Object) -> Result<Created, GatewayError>;
    /// Writes the owned fields of `object` on `id`. NetBird's `PUT`
    /// replaces the whole object: the implementation re-reads it and sends
    /// every other field back as read (D9).
    async fn update(&self, kind: &Kind, id: &str, object: &Object) -> Result<(), GatewayError>;
    /// `NotFound` when it is already gone.
    async fn delete(&self, kind: &Kind, id: &str) -> Result<(), GatewayError>;
    async fn groups(&self) -> Result<Vec<Named>, GatewayError>;
    async fn peers(&self) -> Result<Vec<Named>, GatewayError>;
    async fn posture_checks(&self) -> Result<Vec<Named>, GatewayError>;
    /// The account's id and settings (one account per self-hosted server).
    async fn account(&self) -> Result<(String, AccountSettings), GatewayError>;
    /// Writes the `Some` fields of `settings`, every other setting sent
    /// back as read (D9).
    async fn update_account(
        &self,
        id: &str,
        settings: &AccountSettings,
    ) -> Result<(), GatewayError>;
    async fn dns_disabled_groups(&self) -> Result<Vec<String>, GatewayError>;
    async fn set_dns_disabled_groups(&self, groups: &[String]) -> Result<(), GatewayError>;
    /// The id of the service user named `name`.
    async fn service_user(&self, name: &str) -> Result<Option<String>, GatewayError>;
    async fn tokens(&self, user: &str) -> Result<Vec<Token>, GatewayError>;
    async fn create_token(
        &self,
        user: &str,
        name: &str,
        days: u32,
    ) -> Result<NewToken, GatewayError>;
    async fn delete_token(&self, user: &str, id: &str) -> Result<(), GatewayError>;
}

/// Why no gateway could be built for an instance.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayFactoryError {
    /// The instance is gone since it was resolved.
    #[error("{0} not found")]
    InstanceNotFound(BoundInstance),
    /// The token `Secret` or its key is missing / not UTF-8.
    #[error("token secret: {0}")]
    TokenSecret(String),
    /// A local instance's token `Secret` doesn't carry the consent label.
    #[error("{0}")]
    TokenNotAllowed(String),
    /// A Kubernetes API read failed — usually transient.
    #[error("Kubernetes API error: {0}")]
    Kubernetes(String),
    /// The instance's spec can't produce a client.
    #[error("invalid instance: {0}")]
    InvalidSpec(String),
}

impl GatewayFactoryError {
    pub fn reason(&self) -> ReasonCode {
        match self {
            GatewayFactoryError::InstanceNotFound(_) => ReasonCode::InstanceNotFound,
            GatewayFactoryError::TokenSecret(_) => ReasonCode::TokenSecretMissing,
            GatewayFactoryError::TokenNotAllowed(_) => ReasonCode::TokenSecretNotAllowed,
            GatewayFactoryError::Kubernetes(_) => ReasonCode::KubernetesApiError,
            GatewayFactoryError::InvalidSpec(_) => ReasonCode::InvalidSpec,
        }
    }
}

/// The gateway of a resolved instance. Implementations re-read the token
/// `Secret` on every call: rotating it needs no restart.
#[async_trait::async_trait]
pub trait GatewayFactory: Send + Sync {
    async fn gateway_for(
        &self,
        instance: &BoundInstance,
    ) -> Result<Arc<dyn RemoteGateway>, GatewayFactoryError>;
}

/// The reason code of an instance that couldn't be resolved.
pub fn instance_reason(err: &InstanceError) -> ReasonCode {
    match err {
        InstanceError::Kubernetes(_) => ReasonCode::KubernetesApiError,
        InstanceError::Resolve(e) => match e {
            ResolveError::NotFound { .. } | ResolveError::NoInstance => {
                ReasonCode::InstanceNotFound
            }
            ResolveError::Ambiguous { .. } => ReasonCode::InstanceAmbiguous,
            ResolveError::InvalidRef(_) => ReasonCode::InvalidSpec,
            ResolveError::OutsideScope(_) | ResolveError::NotShared { .. } => {
                ReasonCode::InstanceNotAllowed
            }
            ResolveError::BindingChanged { .. } => ReasonCode::InstanceBindingChanged,
        },
    }
}

/// A referenced CR as its status shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefState {
    pub remote_id: Option<String>,
    pub ready: bool,
    pub instance: Option<BoundInstance>,
    /// A `NetbirdNetwork`: its resources, by name.
    pub resources: BTreeMap<String, ResourceRef>,
    /// A `NetbirdGroup`: its NetBird name (`displayName`, else its own).
    pub remote_name: Option<String>,
}

/// What the webhook and the reconcilers read of an instance.
#[derive(Debug, Clone, PartialEq)]
pub struct InstanceSettings {
    /// Its `Ready` condition is `True`.
    pub ready: bool,
    pub default_backend: SecretStoreBackend,
    pub vault: Option<VaultPaths>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultPaths {
    pub mount: String,
    pub path_prefix: String,
    pub path_grants: Vec<VaultPathGrant>,
}

/// Status fields of the CR being reconciled, written at once instead of
/// with the reconcile's final status: the id of a remote object just
/// created, so a pass cut short (an answer lost, the pod killed) never
/// creates that object a second time. `fields` is a JSON object of status
/// fields (`null` drops one).
#[async_trait::async_trait]
pub trait StatusRecorder: Send + Sync {
    async fn record(&self, fields: serde_json::Value) -> Result<(), String>;
}

/// Records nothing: dry runs, and the importer, whose adoption seeds the
/// status itself.
pub struct NoRecord;

#[async_trait::async_trait]
impl StatusRecorder for NoRecord {
    async fn record(&self, _fields: serde_json::Value) -> Result<(), String> {
        Ok(())
    }
}

/// The cluster as the use-cases read it: other CRs and Secrets.
#[async_trait::async_trait]
pub trait ClusterReader: Send + Sync {
    /// The `NetbirdGroup` `name` (cluster-scoped).
    async fn group(&self, name: &str) -> Result<Option<RefState>, ClusterError>;
    /// The `NetbirdNetwork` `name` of `namespace`.
    async fn network(&self, namespace: &str, name: &str) -> Result<Option<RefState>, ClusterError>;
    /// The resources of the `NetbirdNetwork` `network` that the
    /// `NetbirdPolicy`s of `namespace` name (`sourceResource` /
    /// `destinationResource`), as `(policy, resource)`.
    async fn network_resource_users(
        &self,
        namespace: &str,
        network: &str,
    ) -> Result<Vec<(String, String)>, ClusterError>;
    /// The names of the `NetbirdAccountSettings` bound to `instance` or to
    /// another instance on the same NetBird server (one account per
    /// server), oldest first.
    async fn account_settings_on(
        &self,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError>;
    /// The instance's readiness and secret store.
    async fn instance_settings(
        &self,
        instance: &BoundInstance,
    ) -> Result<Option<InstanceSettings>, ClusterError>;
    /// The CRs of `kind` (`NetbirdGroup`…) whose status records `remote_id`
    /// on `instance` or on another instance with the same NetBird server
    /// (same normalised URL), as `Kind/<namespace>/<name>` (`Kind/<name>`
    /// when cluster-scoped): the importer's unique-claim guard.
    async fn claimants(
        &self,
        kind: &str,
        remote_id: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError>;
    /// The `NetbirdPolicy`s whose NetBird name is `name`, bound to
    /// `instance` or to another instance on the same NetBird server, as
    /// `NetbirdPolicy/<namespace>/<name>` (NetBird doesn't keep policy
    /// names unique). A CR whose instance can't be resolved isn't counted.
    async fn policies_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError>;
    /// The `NetbirdGroup`s whose NetBird name is `name`, bound to `instance`
    /// or to another instance on the same NetBird server, as
    /// `NetbirdGroup/<name>`. A CR whose instance can't be resolved isn't
    /// counted.
    async fn groups_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError>;
    /// The value under `key` of a `Secret`, `None` when missing.
    async fn secret_value(&self, secret: &SecretKeyRef) -> Result<Option<String>, ClusterError>;
    /// What else manages a `Secret`, `None` when nothing does: an owner
    /// (ExternalSecret, SealedSecret…), a foreign
    /// `app.kubernetes.io/managed-by`, Argo CD or Flux tracking. Such a
    /// controller puts its own value back over the operator's.
    async fn secret_manager(&self, secret: &SecretKeyRef) -> Result<Option<String>, ClusterError>;
    /// Writes `value` under `key` of an existing `Secret` (the instance's
    /// token, renewed).
    async fn write_secret_value(
        &self,
        secret: &SecretKeyRef,
        value: &str,
    ) -> Result<(), ClusterError>;
}

/// The namespace policies, as the CRD spells their rules.
pub type Policies = dyn PolicySource<NamespaceRule>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_onto_reason_codes() {
        for (e, reason) in [
            (GatewayError::Refused("422".into()), ReasonCode::RemoteError),
            (GatewayError::Api("418".into()), ReasonCode::RemoteError),
            (GatewayError::NotFound("g".into()), ReasonCode::RemoteError),
            (
                GatewayError::RateLimited("429".into()),
                ReasonCode::RateLimited,
            ),
        ] {
            assert_eq!(e.reason(), reason, "{e}");
        }
        assert_eq!(
            GatewayFactoryError::Kubernetes("down".into()).reason(),
            ReasonCode::KubernetesApiError
        );
        for (e, reason) in [
            (
                InstanceError::Kubernetes("down".into()),
                ReasonCode::KubernetesApiError,
            ),
            (
                ResolveError::Ambiguous {
                    kind: "NetbirdInstance".into(),
                    count: 2,
                }
                .into(),
                ReasonCode::InstanceAmbiguous,
            ),
            (
                ResolveError::InvalidRef("x".into()).into(),
                ReasonCode::InvalidSpec,
            ),
            (
                ResolveError::OutsideScope("x".into()).into(),
                ReasonCode::InstanceNotAllowed,
            ),
            (
                ResolveError::BindingChanged {
                    name: "nb".into(),
                    recorded: Box::new(BoundInstance::cluster("nb")),
                    now: Box::new(BoundInstance::local("vpn", "nb")),
                }
                .into(),
                ReasonCode::InstanceBindingChanged,
            ),
        ] {
            assert_eq!(instance_reason(&e), reason, "{e}");
        }
    }
}
