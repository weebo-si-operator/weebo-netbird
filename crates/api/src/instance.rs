use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::common::{SecretKeyRef, SecretStoreSpec, TlsOptions, TokenRotation};
use crate::status::Status;

/// The short names the rest of the workspace uses.
pub use self::NetbirdInstance as Instance;
pub use self::NetbirdInstanceSpec as InstanceSpec;

/// Connection to one NetBird server driven through its REST API (external
/// mode). Cluster-scoped: an org-wide piece of infrastructure, not owned
/// by a namespace. `Ready` tells whether the server answers with the token
/// below, in a version this operator supports.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdInstance",
    plural = "netbirdinstances",
    status = "Status",
    printcolumn = r#"{"name":"URL","type":"string","jsonPath":".spec.url"}"#,
    printcolumn = r#"{"name":"Version","type":"string","jsonPath":".status.version"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdInstanceSpec {
    /// Base URL of the NetBird server, the API being `<url>/api`, e.g.
    /// `https://netbird.example.com`. Plain `http://`, or
    /// `tls.insecureSkipVerify`, towards a host outside the cluster shows
    /// `InsecureConnection`.
    pub url: String,
    /// A personal access token of a NetBird service user (role `admin`),
    /// sent as `Authorization: Token`. Read on every reconcile: rotating it
    /// needs no restart. The operator renews it itself (`tokenRotation`).
    pub token_secret_ref: SecretKeyRef,
    /// The renewal of the token above before it expires.
    #[serde(default)]
    pub token_rotation: TokenRotation,
    /// TLS verification of the connection above. Default: the platform
    /// trust store.
    #[serde(default)]
    pub tls: TlsOptions,
    /// Default destination of the secrets the CRs bound to this instance
    /// emit (setup keys), when they list no `secretTargets`. Default: a
    /// Kubernetes `Secret`.
    #[serde(default)]
    pub secret_store: SecretStoreSpec,
}
