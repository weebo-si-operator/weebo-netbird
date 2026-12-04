use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, GroupRef, InstanceRef, yes};
use crate::status::Status;

/// A NetBird nameserver group: the DNS servers the peers of `groups` use,
/// for every domain (`primary`) or for `domains`.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdNameserverGroup",
    plural = "netbirdnameservergroups",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "self.primary != (has(self.domains) && size(self.domains) > 0)",
     "message": "a nameserver group is primary or lists domains, exactly one"}
]))]
pub struct NetbirdNameserverGroupSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The name in NetBird (unique, case-insensitive). Default:
    /// `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Free text shown next to the nameserver group.
    #[serde(default)]
    pub description: String,
    /// Asked in order.
    #[schemars(length(min = 1, max = 3))]
    pub nameservers: Vec<Nameserver>,
    /// The groups whose peers use these nameservers.
    #[schemars(length(min = 1))]
    pub groups: Vec<GroupRef>,
    /// Serves every domain.
    #[serde(default)]
    pub primary: bool,
    /// Serves these domains only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// The domains are also search domains.
    #[serde(default)]
    pub search_domains_enabled: bool,
    /// `false` keeps the nameserver group but stops pushing it to peers.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Nameserver {
    /// An IPv4 or IPv6 address.
    pub ip: String,
    /// `Udp`, the only type NetBird knows.
    #[serde(default)]
    pub ns_type: NsType,
    /// The DNS port (default 53).
    #[serde(default = "default_port")]
    #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum NsType {
    #[default]
    Udp,
}

fn default_port() -> u16 {
    53
}

impl NetbirdNameserverGroup {
    pub fn remote_name(&self) -> String {
        self.spec
            .display_name
            .clone()
            .unwrap_or_else(|| self.name_any())
    }
}
