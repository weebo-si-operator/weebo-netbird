use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use weebo_kit_api::SecretKeyRef;

use crate::status::Status;

/// The short names the rest of the workspace uses.
pub use self::NetbirdInstance as Instance;
pub use self::NetbirdInstanceSpec as InstanceSpec;

/// Connection to one Netbird server. Cluster-scoped: an org-wide piece
/// of infrastructure, not owned by a namespace (a namespace's own server
/// is a `NetbirdLocalInstance`). `Ready` tells whether the server
/// answers with the token below.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdInstance",
    plural = "netbirdinstances",
    status = "Status",
    printcolumn = r#"{"name":"URL","type":"string","jsonPath":".spec.url"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdInstanceSpec {
    /// Base URL of the Netbird server, e.g. `https://example.com`.
    pub url: String,
    /// The API token the operator authenticates with. Read on every
    /// reconcile: rotating it needs no restart.
    pub token_secret_ref: SecretKeyRef,
}
