use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use weebo_kit_api::{LocalSecretKeyRef, LocalTlsOptions, SharedWith};

pub use crate::common::TokenRotation;
use crate::status::Status;

/// The short names the rest of the workspace uses.
pub use self::NetbirdLocalInstance as LocalInstance;
pub use self::NetbirdLocalInstanceSpec as LocalInstanceSpec;

/// A NetBird server owned by a namespace: its token is that namespace's,
/// and only its objects use it unless `sharedWith` says otherwise. Its
/// secrets are written as Kubernetes `Secret`s only. `external` drives an
/// existing server; `managed` (the operator deploying and bootstrapping
/// NetBird itself) comes in a later release and will be exclusive with it.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdLocalInstance",
    plural = "netbirdlocalinstances",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"URL","type":"string","jsonPath":".spec.external.url"}"#,
    printcolumn = r#"{"name":"Version","type":"string","jsonPath":".status.version"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
// RFC 0010 D2: `external` XOR `managed`; `managed` doesn't exist yet.
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "has(self.external)",
    "message": "spec.external is required (spec.managed is not available yet)"
}]))]
pub struct NetbirdLocalInstanceSpec {
    /// An existing NetBird server, driven through its REST API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalNetbird>,
    /// The renewal of the token before it expires.
    #[serde(default)]
    pub token_rotation: TokenRotation,
    /// TLS verification of the API connection, the CA `Secret` in this
    /// namespace.
    #[serde(default)]
    pub tls: LocalTlsOptions,
    /// Other namespaces (or cluster-scoped objects) allowed to use this
    /// instance — and its token. Unset: this namespace only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_with: Option<SharedWith>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExternalNetbird {
    /// Base URL of the NetBird server, the API being `<url>/api`. Plain
    /// `http://`, or `tls.insecureSkipVerify`, towards a host outside the
    /// cluster shows `InsecureConnection`.
    pub url: String,
    /// A personal access token of a NetBird service user, in a `Secret` of
    /// this namespace labelled `netbird.weebo.io/instance-token: "true"`
    /// (without the label the operator doesn't read it).
    pub token_secret_ref: LocalSecretKeyRef,
}

impl weebo_kit_api::SharesItself for LocalInstance {
    fn shared_with(&self) -> Option<&SharedWith> {
        self.spec.shared_with.as_ref()
    }
}
