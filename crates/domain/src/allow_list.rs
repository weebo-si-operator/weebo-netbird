//! `NetbirdNamespacePolicy` on the kit's allow-list engine: which
//! namespaced kinds a namespace may create, and which groups its CRs may
//! put peers or resources into (dimension `groups`, D7). Putting a peer
//! in a group is the privilege in NetBird: a namespace that could set
//! `autoGroups: [weebo_admin]` would hand its keys' peers everything that
//! group reaches. A policy's `sources` are free.

pub use weebo_kit_domain::allow_list::{Decision, Effect};

/// The namespaced kinds a rule may allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SetupKey,
    Policy,
    Route,
    NameserverGroup,
    Network,
}

pub type Rule = weebo_kit_domain::allow_list::Rule<Kind>;

/// The dimension of the groups a CR enters: names of `NetbirdGroup`s for a
/// `{name}` reference, NetBird names for a `{external}` one. Patterns
/// (`exit-node-*`) allowed.
pub const GROUPS: &str = "groups";

/// The policy CRD, as denials name it.
pub const POLICY_KIND: &str = "NetbirdNamespacePolicy";

pub fn rule(
    namespaces: Vec<String>,
    kinds: Vec<Kind>,
    groups: Option<Vec<String>>,
    effect: Effect,
) -> Rule {
    Rule {
        namespaces,
        kinds,
        scopes: groups
            .map(|g| (GROUPS.to_string(), g))
            .into_iter()
            .collect(),
        patterned: [GROUPS].into_iter().collect(),
        effect,
    }
}

/// Whether `namespace` may hold a `kind` entering `groups`. `policies`:
/// one rule list per policy object; none at all allows everything.
pub fn evaluate(
    namespace: &str,
    kind: Kind,
    groups: &[String],
    policies: &[Vec<Rule>],
) -> Decision {
    let request = weebo_kit_domain::allow_list::Request {
        namespace,
        kind,
        references: [(GROUPS, groups)].into_iter().collect(),
    };
    weebo_kit_domain::allow_list::evaluate_policies(POLICY_KIND, &request, policies)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// The weebo5 policy of the RFC: `s3` may attach its own groups and the
    /// exit nodes, `vpn` everything, nobody else `weebo_admin`.
    fn weebo5() -> Vec<Vec<Rule>> {
        vec![vec![
            rule(
                s(&["s3"]),
                vec![Kind::SetupKey, Kind::Network, Kind::Policy],
                Some(s(&["rift-ci", "rift-s3", "exit-node-base"])),
                Effect::Allow,
            ),
            rule(
                s(&["vpn"]),
                vec![
                    Kind::SetupKey,
                    Kind::Route,
                    Kind::Policy,
                    Kind::NameserverGroup,
                ],
                None,
                Effect::Allow,
            ),
            rule(
                s(&["*"]),
                vec![Kind::SetupKey, Kind::Network, Kind::Route],
                Some(s(&["weebo_admin", "exit-node-*"])),
                Effect::Deny,
            ),
        ]]
    }

    #[test]
    fn a_namespace_enters_only_its_groups() {
        let p = weebo5();
        assert_eq!(
            evaluate("s3", Kind::SetupKey, &s(&["rift-ci"]), &p),
            Decision::Allowed
        );
        assert!(matches!(
            evaluate("s3", Kind::SetupKey, &s(&["rift-ci", "weebo_user"]), &p),
            Decision::Denied(_)
        ));
        // A pattern in a Deny rule: exit nodes reserved even to `vpn`'s
        // setup keys here.
        assert!(matches!(
            evaluate("vpn", Kind::SetupKey, &s(&["exit-node-user"]), &p),
            Decision::Denied(_)
        ));
        assert_eq!(
            evaluate("vpn", Kind::Policy, &s(&["weebo_admin"]), &p),
            Decision::Allowed
        );
        assert!(matches!(
            evaluate("default", Kind::Route, &[], &p),
            Decision::Denied(_)
        ));
    }

    #[test]
    fn no_policy_allows_everything() {
        assert_eq!(
            evaluate("any", Kind::SetupKey, &s(&["weebo_admin"]), &[]),
            Decision::Allowed
        );
    }
}
