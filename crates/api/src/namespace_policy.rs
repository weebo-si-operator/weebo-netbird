use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::status::Status;

/// Namespace allow-list of the namespaced kinds, enforced by the admission
/// webhook (CREATE/UPDATE) and re-checked by every reconciler before any
/// NetBird call. It governs the CRs bound to a `NetbirdInstance` (shared by
/// every namespace); a CR bound to a `NetbirdLocalInstance` is bounded by
/// its namespace's own token instead.
///
/// While no `NetbirdNamespacePolicy` exists, everything is allowed. As soon
/// as one exists, a namespaced CR is only accepted if some `Allow` rule
/// matches its namespace and kind and covers every group it puts peers or
/// resources into — and no `Deny` rule matches. Rules of every policy are
/// pooled; a `Deny` always wins.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdNamespacePolicy",
    plural = "netbirdnamespacepolicies",
    status = "Status",
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdNamespacePolicySpec {
    /// The rules, pooled with those of every other policy.
    pub rules: Vec<NamespaceRule>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceRule {
    /// Namespace names, `*` for all, or a prefix glob like `team-*`.
    pub namespaces: Vec<String>,
    /// The namespaced kinds the rule applies to.
    pub allowed_kinds: Vec<NamespacedKind>,
    /// The groups the objects may put peers or resources into: a setup
    /// key's `autoGroups`, a route's `peerGroups`, `groups` and
    /// `accessControlGroups`, a nameserver group's `groups`, a network
    /// resource's `groups` and a router's `peerGroups`, a policy rule's
    /// `destinations` and `authorizedGroups` (its `sources` too when it is
    /// `bidirectional`).
    /// Names of `NetbirdGroup`s for `{name}` references, NetBird names for
    /// `{external}` ones; exact, `*`, or a prefix glob like `exit-node-*`.
    /// Unset: any. On a `Deny` rule: deny requests entering one of these,
    /// a `NetbirdGroup` matching by its name or its NetBird name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_groups: Option<Vec<String>>,
    /// The single peers a route's `peer` or a network router's `peer` may
    /// name (NetBird peer names; exact, `*`, or a prefix glob). Unset: none
    /// when `allowedGroups` is set, else any. On a `Deny` rule: deny
    /// requests naming one of these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_peers: Option<Vec<String>>,
    /// `Allow` (default) lets matching objects in; `Deny` refuses them,
    /// whatever any `Allow` rule says.
    #[serde(default)]
    pub effect: Effect,
}

/// The namespaced kinds a rule may allow.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, JsonSchema, PartialEq, Eq)]
pub enum NamespacedKind {
    NetbirdSetupKey,
    NetbirdPolicy,
    NetbirdRoute,
    NetbirdNameserverGroup,
    NetbirdNetwork,
}

impl NamespacedKind {
    pub fn to_domain(self) -> domain::allow_list::Kind {
        use domain::allow_list::Kind;
        match self {
            NamespacedKind::NetbirdSetupKey => Kind::SetupKey,
            NamespacedKind::NetbirdPolicy => Kind::Policy,
            NamespacedKind::NetbirdRoute => Kind::Route,
            NamespacedKind::NetbirdNameserverGroup => Kind::NameserverGroup,
            NamespacedKind::NetbirdNetwork => Kind::Network,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum Effect {
    #[default]
    Allow,
    Deny,
}

impl NamespaceRule {
    /// The rule as the kit's allow-list engine reads it.
    pub fn to_domain(&self) -> domain::allow_list::Rule {
        let effect = match self.effect {
            Effect::Allow => domain::allow_list::Effect::Allow,
            Effect::Deny => domain::allow_list::Effect::Deny,
        };
        domain::allow_list::rule(
            self.namespaces.clone(),
            self.allowed_kinds.iter().map(|k| k.to_domain()).collect(),
            self.allowed_groups.clone(),
            self.allowed_peers.clone(),
            effect,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_policy_parses() {
        let spec: NetbirdNamespacePolicySpec = serde_json::from_value(serde_json::json!({
            "rules": [
                {"namespaces": ["s3"], "allowedKinds": ["NetbirdSetupKey", "NetbirdNetwork", "NetbirdPolicy"],
                 "allowedGroups": ["rift-ci", "rift-s3", "exit-node-base"]},
                {"effect": "Deny", "namespaces": ["*"], "allowedKinds": ["NetbirdSetupKey"],
                 "allowedGroups": ["weebo_admin"]},
            ]
        }))
        .unwrap();
        let deny = spec.rules[1].to_domain();
        assert_eq!(deny.effect, domain::allow_list::Effect::Deny);
        assert_eq!(deny.scopes.keys().collect::<Vec<_>>(), ["groups"]);
    }
}
