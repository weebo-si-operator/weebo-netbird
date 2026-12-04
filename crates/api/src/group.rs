use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, InstanceRef};
use crate::status::Status;

/// A NetBird group, the unit every route, policy, setup key and network
/// resource points at. Cluster-scoped: referenced from every namespace
/// (D3). Only its name is owned: its peers come from setup keys and JWT
/// propagation, its resources from networks, and are left as they are.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdGroup",
    plural = "netbirdgroups",
    status = "Status",
    printcolumn = r#"{"name":"Name","type":"string","jsonPath":".spec.displayName"}"#,
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdGroupSpec {
    /// The `NetbirdInstance` or `NetbirdLocalInstance` the group lives on.
    /// Unset: the only `NetbirdInstance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The group's name in NetBird. Default: `metadata.name`. NetBird
    /// refuses a second group of the same name at creation; a rename onto
    /// a taken name is refused by the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub display_name: Option<String>,
    /// `Delete` (default) removes the group from NetBird with the CR.
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

impl NetbirdGroup {
    pub fn remote_name(&self) -> String {
        self.spec
            .display_name
            .clone()
            .unwrap_or_else(|| self.name_any())
    }
}
