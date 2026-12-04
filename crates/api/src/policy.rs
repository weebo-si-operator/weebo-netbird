use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, GroupRef, InstanceRef, PostureCheckRef, yes};
use crate::status::Status;

/// A NetBird access-control policy, its rules embedded (NetBird has no
/// endpoint per rule, D8): the whole list is owned, compared by rule name.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdPolicy",
    plural = "netbirdpolicies",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdPolicySpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The policy's name in NetBird. Default: `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Free text shown next to the policy.
    #[serde(default)]
    pub description: String,
    /// `false` keeps the policy but stops enforcing it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The policy's rules. The whole list is owned, matched by `name`.
    #[schemars(length(min = 1))]
    pub rules: Vec<PolicyRule>,
    /// The posture checks a source peer must pass for the rules to apply
    /// to it (NetBird version, OS, location…), by their NetBird names.
    /// Unset: the policy keeps whatever NetBird holds (set in the
    /// dashboard). Set, even to `[]`: owned, the list replaces NetBird's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_posture_checks: Option<Vec<PostureCheckRef>>,
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "(has(self.sources) && size(self.sources) > 0) != has(self.sourceResource)",
     "message": "a rule takes sources or one sourceResource, exactly one: to target several resources, put them in a group (the network's resources[].groups) and use sources"},
    {"rule": "(has(self.destinations) && size(self.destinations) > 0) != has(self.destinationResource)",
     "message": "a rule takes destinations or one destinationResource, exactly one: to target several resources, put them in a group (the network's resources[].groups) and use destinations"}
]))]
pub struct PolicyRule {
    /// Unique in the policy: rules are matched by name.
    #[schemars(length(min = 1))]
    pub name: String,
    /// Free text shown next to the rule.
    #[serde(default)]
    pub description: String,
    /// `false` keeps the rule but stops enforcing it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `Accept` (default) or `Drop` the matching traffic.
    #[serde(default)]
    pub action: RuleAction,
    /// `true`: traffic allowed both ways (the NetBird dashboard's
    /// default); `false`: from the sources to the destinations only.
    /// Required, no default: every rule states its direction.
    pub bidirectional: bool,
    /// The protocol the rule matches: `All` (default), `Tcp`, `Udp`,
    /// `Icmp`, or `NetbirdSsh` (SSH access through the remote server).
    #[serde(default)]
    pub protocol: RuleProtocol,
    /// Single ports, `"1"` to `"65535"`; `Tcp` and `Udp` only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    /// Port ranges, `start` to `end` inclusive; `Tcp` and `Udp` only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_ranges: Vec<PortRange>,
    /// The groups the traffic comes from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<GroupRef>,
    /// The groups the traffic goes to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<GroupRef>,
    /// A resource of a `NetbirdNetwork` of this namespace as the source,
    /// instead of `sources`. One resource (NetBird takes one per side); to
    /// target several, put them in a group with the network's
    /// `resources[].groups` and use `sources`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_resource: Option<NetworkResourceRef>,
    /// A resource of a `NetbirdNetwork` of this namespace as the
    /// destination, instead of `destinations`. One resource (NetBird takes
    /// one per side); to target several, put them in a group with the
    /// network's `resources[].groups` and use `destinations`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_resource: Option<NetworkResourceRef>,
    /// `NetbirdSsh`: the groups whose users may log in, and as which local
    /// users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_groups: Vec<AuthorizedGroup>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum RuleAction {
    #[default]
    Accept,
    Drop,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum RuleProtocol {
    #[default]
    All,
    Tcp,
    Udp,
    Icmp,
    NetbirdSsh,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, JsonSchema, PartialEq, Eq)]
pub struct PortRange {
    /// First port of the range.
    #[schemars(range(min = 1, max = 65535))]
    pub start: u16,
    /// Last port of the range, included.
    #[schemars(range(min = 1, max = 65535))]
    pub end: u16,
}

/// A resource of a `NetbirdNetwork`, by the names the CR gives them.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkResourceRef {
    /// `metadata.name` of a `NetbirdNetwork` of this namespace.
    pub network: String,
    /// The `name` of one of its `resources`.
    pub resource: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedGroup {
    pub group: GroupRef,
    /// Local users of the destination peers. Empty: any.
    #[serde(default)]
    pub local_users: Vec<String>,
}

impl NetbirdPolicy {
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
        let spec: NetbirdPolicySpec = serde_json::from_value(serde_json::json!({
            "displayName": "Rift CI to S3",
            "rules": [{"name": "rift-ci-s3", "protocol": "Tcp", "ports": ["9000"], "bidirectional": false,
                       "sources": [{"name": "rift-ci"}], "destinations": [{"name": "rift-s3"}]}],
        }))
        .unwrap();
        assert!(spec.enabled);
        assert_eq!(spec.rules[0].action, RuleAction::Accept);
        assert_eq!(spec.rules[0].protocol, RuleProtocol::Tcp);
    }
}
