//! `NetbirdNamespacePolicy` on the kit's allow-list engine: which
//! namespaced kinds a namespace may create, and which groups its CRs may
//! put peers or resources into (dimension `groups`, D7). Putting a peer
//! in a group is the privilege in NetBird: a namespace that could set
//! `autoGroups: [weebo_admin]` would hand its keys' peers everything that
//! group reaches. A policy's `sources` are free, unless the rule is
//! bidirectional. A route or network router naming a single peer is in
//! dimension `peers`: an `Allow` rule that limits groups allows no named
//! peer but the ones it lists.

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

/// The dimension of the peers a route or a network router names (NetBird
/// peer names). Patterns allowed.
pub const PEERS: &str = "peers";

/// The policy CRD, as denials name it.
pub const POLICY_KIND: &str = "NetbirdNamespacePolicy";

pub fn rule(
    namespaces: Vec<String>,
    kinds: Vec<Kind>,
    groups: Option<Vec<String>>,
    peers: Option<Vec<String>>,
    effect: Effect,
) -> Rule {
    // An Allow rule limiting groups limits named peers too: none by default
    // (a named peer would get around the groups). A Deny rule only denies
    // the peers it lists.
    let peers = match (&groups, effect) {
        (Some(_), Effect::Allow) => Some(peers.unwrap_or_default()),
        _ => peers,
    };
    Rule {
        namespaces,
        kinds,
        scopes: [(GROUPS, groups), (PEERS, peers)]
            .into_iter()
            .filter_map(|(d, names)| Some((d.to_string(), names?)))
            .collect(),
        patterned: [GROUPS, PEERS].into_iter().collect(),
        effect,
    }
}

/// Whether `namespace` may hold a `kind` entering `groups` and naming
/// `peers`. `policies`: one rule list per policy object; none at all
/// allows everything.
pub fn evaluate(
    namespace: &str,
    kind: Kind,
    groups: &[String],
    peers: &[String],
    policies: &[Vec<Rule>],
) -> Decision {
    let request = weebo_kit_domain::allow_list::Request {
        namespace,
        kind,
        references: [(GROUPS, groups), (PEERS, peers)].into_iter().collect(),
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
                None,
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
                None,
                Effect::Allow,
            ),
            rule(
                s(&["*"]),
                vec![Kind::SetupKey, Kind::Network, Kind::Route],
                Some(s(&["weebo_admin", "exit-node-*"])),
                None,
                Effect::Deny,
            ),
        ]]
    }

    #[test]
    fn a_rule_limiting_groups_allows_only_the_peers_it_lists() {
        let p = weebo5();
        let gateway = s(&["prod-gateway"]);
        assert!(matches!(
            evaluate("s3", Kind::Network, &s(&["rift-s3"]), &gateway, &p),
            Decision::Denied(_)
        ));
        // `vpn` limits no group: any peer.
        assert_eq!(
            evaluate("vpn", Kind::Route, &[], &gateway, &p),
            Decision::Allowed
        );
        let listed = vec![vec![rule(
            s(&["s3"]),
            vec![Kind::Network],
            Some(s(&["rift-s3"])),
            Some(s(&["s3-*"])),
            Effect::Allow,
        )]];
        assert_eq!(
            evaluate(
                "s3",
                Kind::Network,
                &s(&["rift-s3"]),
                &s(&["s3-gw"]),
                &listed
            ),
            Decision::Allowed
        );
        assert!(matches!(
            evaluate("s3", Kind::Network, &[], &gateway, &listed),
            Decision::Denied(_)
        ));
    }

    #[test]
    fn a_namespace_enters_only_its_groups() {
        let p = weebo5();
        assert_eq!(
            evaluate("s3", Kind::SetupKey, &s(&["rift-ci"]), &[], &p),
            Decision::Allowed
        );
        assert!(matches!(
            evaluate(
                "s3",
                Kind::SetupKey,
                &s(&["rift-ci", "weebo_user"]),
                &[],
                &p
            ),
            Decision::Denied(_)
        ));
        // A pattern in a Deny rule: exit nodes reserved even to `vpn`'s
        // setup keys here.
        assert!(matches!(
            evaluate("vpn", Kind::SetupKey, &s(&["exit-node-user"]), &[], &p),
            Decision::Denied(_)
        ));
        assert_eq!(
            evaluate("vpn", Kind::Policy, &s(&["weebo_admin"]), &[], &p),
            Decision::Allowed
        );
        assert!(matches!(
            evaluate("default", Kind::Route, &[], &[], &p),
            Decision::Denied(_)
        ));
    }

    #[test]
    fn no_policy_allows_everything() {
        assert_eq!(
            evaluate("any", Kind::SetupKey, &s(&["weebo_admin"]), &[], &[]),
            Decision::Allowed
        );
    }
}
