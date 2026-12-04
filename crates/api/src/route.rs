use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, GroupRef, InstanceRef, yes};
use crate::status::Status;

/// A NetBird network route (`/api/routes`): a CIDR (exit nodes included,
/// `0.0.0.0/0`) or a list of domains, served by a peer or the peers of
/// some groups, to the peers of `groups`.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdRoute",
    plural = "netbirdroutes",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"Network","type":"string","jsonPath":".spec.network"}"#,
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.network) != (has(self.domains) && size(self.domains) > 0)",
     "message": "a route takes a network or domains, exactly one"},
    {"rule": "has(self.peer) != (has(self.peerGroups) && size(self.peerGroups) > 0)",
     "message": "a route takes a peer or peerGroups, exactly one"}
]))]
pub struct NetbirdRouteSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// NetBird's HA identifier: routes sharing it are one route served by
    /// several peers (not a `NetbirdNetwork`). Default: `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 40))]
    pub network_id: Option<String>,
    /// Free text shown next to the route.
    #[serde(default)]
    pub description: String,
    /// `false` keeps the route but stops pushing it to peers.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The routing peer, by its NetBird name (must be unique).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// The groups whose peers route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_groups: Vec<GroupRef>,
    /// The routed CIDR, IPv4 or IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The routed domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Lower wins between routes of the same network.
    #[serde(default = "default_metric")]
    #[schemars(range(min = 1, max = 9999))]
    pub metric: u16,
    /// The routing peers masquerade the traffic.
    #[serde(default = "yes")]
    pub masquerade: bool,
    /// The groups whose peers get the route.
    #[schemars(length(min = 1))]
    pub groups: Vec<GroupRef>,
    /// Restricts the route to these groups' peers (route ACL).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_control_groups: Vec<GroupRef>,
    /// Domains: keep the resolved IPs routed after the domain changes.
    #[serde(default)]
    pub keep_route: bool,
    /// The route is not applied on its own on clients (exit nodes picked
    /// by hand).
    #[serde(default)]
    pub skip_auto_apply: bool,
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

fn default_metric() -> u16 {
    9999
}

impl NetbirdRoute {
    pub fn network_id(&self) -> String {
        self.spec
            .network_id
            .clone()
            .unwrap_or_else(|| self.name_any())
    }
}
