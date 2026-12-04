use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, GroupRef, InstanceRef, yes};
use crate::status::Status;

/// A NetBird network, its resources and routers embedded (D6): they only
/// make sense in it. Their ids are kept in `status.resources` and
/// `status.routers`; one removed from the spec is deleted.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdNetwork",
    plural = "netbirdnetworks",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdNetworkSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The network's name in NetBird. Default: `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Free text shown next to the network.
    #[serde(default)]
    pub description: String,
    /// The addresses the network gives access to. The whole list is
    /// owned: a resource removed from it is deleted.
    #[serde(default)]
    #[schemars(length(max = 64))]
    pub resources: Vec<NetworkResource>,
    /// The peers that route traffic to the resources. The whole list is
    /// owned: a router removed from it is deleted.
    #[serde(default)]
    #[schemars(length(max = 16))]
    pub routers: Vec<NetworkRouter>,
    /// `Delete` (default) deletes the network, its resources and routers.
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NetworkResource {
    /// Unique in the network: resources are matched by name.
    #[schemars(length(min = 1))]
    pub name: String,
    /// Free text shown next to the resource.
    #[serde(default)]
    pub description: String,
    /// An IP, a CIDR or a domain (`*.example.com` allowed).
    pub address: String,
    /// The groups the resource is part of (policies reach it through them).
    #[serde(default)]
    pub groups: Vec<GroupRef>,
    /// `false` keeps the resource but makes it unreachable.
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.peer) != (has(self.peerGroups) && size(self.peerGroups) > 0)",
     "message": "a router takes a peer or peerGroups, exactly one"}
]))]
pub struct NetworkRouter {
    /// Matches the router across reconciles. Default: `router-<index>`
    /// (reordering unnamed routers rewrites them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The routing peer, by its NetBird name (must be unique).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// The groups whose peers route the network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_groups: Vec<GroupRef>,
    /// Lower wins between routers of the network (1-9999, default 9999).
    #[serde(default = "default_metric")]
    #[schemars(range(min = 1, max = 9999))]
    pub metric: u16,
    /// The router masquerades the traffic (source NAT).
    #[serde(default = "yes")]
    pub masquerade: bool,
    /// `false` keeps the router but stops it routing.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_metric() -> u16 {
    9999
}

impl NetworkRouter {
    /// The key a router is matched by: its `name`, or `router-<index>`.
    pub fn key(&self, index: usize) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("router-{index}"))
    }
}

impl NetbirdNetwork {
    pub fn remote_name(&self) -> String {
        self.spec
            .display_name
            .clone()
            .unwrap_or_else(|| self.name_any())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_example_parses() {
        let spec: NetbirdNetworkSpec = serde_json::from_value(serde_json::json!({
            "description": "RustFS S3 API, for the Rift of Sym release workflow",
            "resources": [{"name": "rustfs-svc", "address": "rustfs-svc.s3.svc.cluster.local",
                           "groups": [{"name": "rift-s3"}]}],
            "routers": [{"peerGroups": [{"name": "exit-node-base"}], "masquerade": true}],
        }))
        .unwrap();
        assert_eq!(spec.routers[0].key(0), "router-0");
        assert_eq!(spec.routers[0].metric, 9999);
        assert!(spec.resources[0].enabled);
    }
}
