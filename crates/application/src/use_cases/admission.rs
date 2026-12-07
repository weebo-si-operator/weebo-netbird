//! Spec checks NetBird would refuse with a `422`: run by the admission
//! webhook and again by each reconcile (`InvalidSpec` either side). The
//! CRDs' CEL rules hold the exclusive fields; these add what CEL can't
//! parse (CIDRs, domains, ports).

use api::account_settings::NetbirdAccountSettingsSpec;
use api::common::GroupRef;
use api::identity_provider::NetbirdIdentityProviderSpec;
use api::nameserver_group::NetbirdNameserverGroupSpec;
use api::network::NetbirdNetworkSpec;
use api::policy::{NetbirdPolicySpec, RuleProtocol};
use api::route::NetbirdRouteSpec;
use api::setup_key::NetbirdSetupKeySpec;
use domain::validate;

pub fn check_policy(spec: &NetbirdPolicySpec) -> Result<(), String> {
    let mut names = std::collections::BTreeSet::new();
    for rule in &spec.rules {
        if !names.insert(&rule.name) {
            return Err(format!("rule name {:?} is used twice", rule.name));
        }
        // One resource per side (NetBird's API): several go through a group.
        for (groups, resource, side) in [
            (&rule.sources, &rule.source_resource, "source"),
            (
                &rule.destinations,
                &rule.destination_resource,
                "destination",
            ),
        ] {
            validate::exactly_one(
                (&format!("{side}s"), !groups.is_empty()),
                (&format!("{side}Resource"), resource.is_some()),
            )
            .map_err(|e| {
                format!(
                    "rule {:?}: {e}; a rule takes one {side}Resource: to target several \
                     resources, put them in a group (the network's resources[].groups) and \
                     use {side}s",
                    rule.name
                )
            })?;
        }
        let takes_ports = matches!(rule.protocol, RuleProtocol::Tcp | RuleProtocol::Udp);
        if !takes_ports && !(rule.ports.is_empty() && rule.port_ranges.is_empty()) {
            return Err(format!(
                "rule {:?}: ports are only allowed with Tcp and Udp",
                rule.name
            ));
        }
        rule.ports.iter().try_for_each(|p| validate::port(p))?;
        rule.port_ranges
            .iter()
            .try_for_each(|r| validate::port_range(r.start, r.end))?;
        if !rule.authorized_groups.is_empty() && rule.protocol != RuleProtocol::NetbirdSsh {
            return Err(format!(
                "rule {:?}: authorizedGroups need protocol NetbirdSsh",
                rule.name
            ));
        }
    }
    Ok(())
}

pub fn check_route(spec: &NetbirdRouteSpec, network_id: &str) -> Result<(), String> {
    validate::network_id(network_id)?;
    validate::exactly_one(
        ("network", spec.network.is_some()),
        ("domains", !spec.domains.is_empty()),
    )?;
    validate::exactly_one(
        ("peer", spec.peer.is_some()),
        ("peerGroups", !spec.peer_groups.is_empty()),
    )?;
    if let Some(network) = &spec.network {
        validate::cidr(network)?;
    }
    spec.domains
        .iter()
        .try_for_each(|d| validate::domain_name(d.strip_prefix("*.").unwrap_or(d)))?;
    if spec.groups.is_empty() {
        return Err("a route needs at least one distribution group".into());
    }
    Ok(())
}

pub fn check_nameserver_group(spec: &NetbirdNameserverGroupSpec) -> Result<(), String> {
    validate::nameserver_scope(spec.primary, &spec.domains)?;
    if !(1..=3).contains(&spec.nameservers.len()) {
        return Err("a nameserver group lists 1 to 3 nameservers".into());
    }
    for ns in &spec.nameservers {
        ns.ip
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("nameserver {:?} is not an IP address", ns.ip))?;
    }
    spec.domains
        .iter()
        .try_for_each(|d| validate::domain_name(d))?;
    if spec.groups.is_empty() {
        return Err("a nameserver group needs at least one group".into());
    }
    Ok(())
}

pub fn check_network(spec: &NetbirdNetworkSpec) -> Result<(), String> {
    let mut names = std::collections::BTreeSet::new();
    for r in &spec.resources {
        if !names.insert(&r.name) {
            return Err(format!("resource name {:?} is used twice", r.name));
        }
        validate::resource_address(&r.address)?;
    }
    let mut names = std::collections::BTreeSet::new();
    for router in &spec.routers {
        if !names.insert(&router.name) {
            return Err(format!("router name {:?} is used twice", router.name));
        }
        validate::exactly_one(
            ("peer", router.peer.is_some()),
            ("peerGroups", !router.peer_groups.is_empty()),
        )?;
    }
    Ok(())
}

/// A resource recorded in `status.resources` but gone from the spec that
/// a `NetbirdPolicy` still names (`users`: `(policy, resource)`): NetBird
/// would delete it and leave the policy's rule pointing at nothing.
pub fn check_removed_resources(
    spec: &NetbirdNetworkSpec,
    status: Option<&api::status::Status>,
    users: &[(String, String)],
) -> Result<(), String> {
    let removed = |name: &String| {
        status.is_some_and(|s| s.resources.iter().any(|r| &r.name == name))
            && !spec.resources.iter().any(|r| &r.name == name)
    };
    match users.iter().find(|(_, resource)| removed(resource)) {
        Some((policy, resource)) => Err(format!(
            "resource {resource:?} is still used by NetbirdPolicy {policy:?}: remove it from the policy first"
        )),
        None => Ok(()),
    }
}

pub fn check_setup_key(spec: &NetbirdSetupKeySpec) -> Result<(), String> {
    if spec.secret_targets.iter().any(|t| t.key.is_empty()) {
        return Err("a secret target's key can't be empty".into());
    }
    // A write replaces the whole secret: a second key on the same target
    // would erase the first, and its loss re-issue the key on every pass.
    let targets = &spec.secret_targets;
    if let Some((i, t)) = (targets.iter().enumerate())
        .find(|(i, t)| targets.iter().take(*i).any(|o| o.target == t.target))
    {
        return Err(format!(
            "secret target {i} ({:?}) is used twice: one target holds one key",
            t.target.name
        ));
    }
    Ok(())
}

pub fn check_account_settings(spec: &NetbirdAccountSettingsSpec) -> Result<(), String> {
    if let Some(range) = &spec.network_range {
        validate::cidr(range)?;
    }
    if let Some(domain) = &spec.dns_domain {
        validate::domain_name(domain)?;
    }
    for e in [
        &spec.peer_login_expiration,
        &spec.peer_inactivity_expiration,
    ]
    .into_iter()
    .flatten()
    {
        if e.duration.is_some_and(|d| d < 3600) {
            return Err("an expiration lasts at least 3600 seconds".into());
        }
    }
    Ok(())
}

pub fn check_identity_provider(spec: &NetbirdIdentityProviderSpec) -> Result<(), String> {
    if !spec.issuer.starts_with("https://") {
        return Err(format!("issuer {:?} must be an https:// URL", spec.issuer));
    }
    Ok(())
}

/// The groups a CR enters, as the namespace policy sees them (D7): a
/// policy's destinations and SSH groups. Its sources are free, unless the
/// rule is bidirectional: they then receive traffic as well.
pub fn groups_of_policy(spec: &NetbirdPolicySpec) -> Vec<&GroupRef> {
    spec.rules
        .iter()
        .flat_map(|r| {
            let sources = r.sources.iter().filter(|_| r.bidirectional);
            r.destinations
                .iter()
                .chain(sources)
                .chain(r.authorized_groups.iter().map(|a| &a.group))
        })
        .collect()
}

/// The single peers a route or a network's routers name (D7, dimension
/// `peers`).
pub fn peers_of_route(spec: &NetbirdRouteSpec) -> Vec<String> {
    spec.peer.iter().cloned().collect()
}

pub fn peers_of_network(spec: &NetbirdNetworkSpec) -> Vec<String> {
    spec.routers.iter().filter_map(|r| r.peer.clone()).collect()
}

pub fn groups_of_route(spec: &NetbirdRouteSpec) -> Vec<&GroupRef> {
    spec.peer_groups
        .iter()
        .chain(&spec.groups)
        .chain(&spec.access_control_groups)
        .collect()
}

pub fn groups_of_network(spec: &NetbirdNetworkSpec) -> Vec<&GroupRef> {
    spec.resources
        .iter()
        .flat_map(|r| &r.groups)
        .chain(spec.routers.iter().flat_map(|r| &r.peer_groups))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A policy of one rule, one way unless the rule says otherwise.
    fn policy(mut rule: serde_json::Value) -> NetbirdPolicySpec {
        if rule.get("bidirectional").is_none() {
            rule["bidirectional"] = false.into();
        }
        serde_json::from_value(serde_json::json!({ "rules": [rule] })).unwrap()
    }

    #[test]
    fn policy_rules() {
        let missing_direction = serde_json::from_value::<NetbirdPolicySpec>(serde_json::json!({
            "rules": [{"name": "x", "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}]
        }));
        assert!(missing_direction.is_err(), "bidirectional is required");
        let ok = policy(
            serde_json::json!({"name": "ssh", "protocol": "Tcp", "ports": ["22"],
            "sources": [{"name": "a"}], "destinations": [{"external": "b"}]}),
        );
        assert_eq!(check_policy(&ok), Ok(()));
        let ports_on_all = policy(serde_json::json!({"name": "x", "ports": ["22"],
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}));
        assert!(check_policy(&ports_on_all).is_err());
        let no_destination = policy(serde_json::json!({"name": "x", "sources": [{"name": "a"}]}));
        assert!(check_policy(&no_destination).is_err());
        let both = policy(serde_json::json!({"name": "x", "sources": [{"name": "a"}],
            "destinations": [{"name": "b"}],
            "destinationResource": {"network": "n", "resource": "r"}}));
        let e = check_policy(&both).unwrap_err();
        assert!(
            e.contains("are exclusive") && e.contains("resources[].groups"),
            "{e}"
        );
    }

    #[test]
    fn routes() {
        let spec: NetbirdRouteSpec = serde_json::from_value(serde_json::json!({
            "network": "0.0.0.0/0", "peerGroups": [{"name": "exit"}], "groups": [{"name": "all"}]
        }))
        .unwrap();
        assert_eq!(check_route(&spec, "exit"), Ok(()));
        assert!(check_route(&spec, &"x".repeat(41)).is_err());
        let both: NetbirdRouteSpec = serde_json::from_value(serde_json::json!({
            "network": "10.0.0.0/8", "domains": ["a.example"], "peer": "p", "groups": [{"name": "all"}]
        }))
        .unwrap();
        assert!(check_route(&both, "x").is_err());
    }

    fn spec<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    fn refused<T>(check: Result<(), String>, why: &str) -> Option<T> {
        let e = check.unwrap_err();
        assert!(e.contains(why), "{e:?} doesn't say {why:?}");
        None
    }

    #[test]
    fn policy_rule_names_ports_and_ssh_groups() {
        let rule = serde_json::json!({"name": "x", "protocol": "Tcp", "bidirectional": false,
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]});
        let twice: NetbirdPolicySpec = spec(serde_json::json!({"rules": [rule, rule]}));
        refused::<()>(check_policy(&twice), "used twice");
        let bad_port = policy(
            serde_json::json!({"name": "x", "protocol": "Udp", "ports": ["70000"],
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}),
        );
        assert!(check_policy(&bad_port).is_err());
        let bad_range = policy(serde_json::json!({"name": "x", "protocol": "Tcp",
            "portRanges": [{"start": 90, "end": 80}],
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}));
        assert!(check_policy(&bad_range).is_err());
        let ssh_groups = policy(serde_json::json!({"name": "x", "protocol": "Tcp",
            "authorizedGroups": [{"group": {"name": "ops"}}],
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}));
        refused::<()>(check_policy(&ssh_groups), "NetbirdSsh");
        let ssh = policy(serde_json::json!({"name": "x", "protocol": "NetbirdSsh",
            "authorizedGroups": [{"group": {"name": "ops"}, "localUsers": ["root"]}],
            "sources": [{"name": "a"}], "destinations": [{"name": "b"}]}));
        assert_eq!(check_policy(&ssh), Ok(()));
        let names: Vec<&str> = groups_of_policy(&ssh)
            .iter()
            .map(|g| g.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, ["b", "ops"]);
    }

    #[test]
    fn route_targets_and_groups() {
        let domains: NetbirdRouteSpec = spec(serde_json::json!({
            "domains": ["*.corp.example"], "peer": "p", "groups": [{"name": "all"}],
            "accessControlGroups": [{"name": "acl"}]
        }));
        assert_eq!(check_route(&domains, "corp"), Ok(()));
        assert_eq!(groups_of_route(&domains).len(), 2);
        let bad_domain: NetbirdRouteSpec = spec(serde_json::json!({
            "domains": ["not a domain"], "peer": "p", "groups": [{"name": "all"}]
        }));
        assert!(check_route(&bad_domain, "corp").is_err());
        let bad_cidr: NetbirdRouteSpec = spec(serde_json::json!({
            "network": "10.0.0.0/33", "peer": "p", "groups": [{"name": "all"}]
        }));
        assert!(check_route(&bad_cidr, "corp").is_err());
        let no_peer: NetbirdRouteSpec = spec(serde_json::json!({
            "network": "10.0.0.0/8", "groups": [{"name": "all"}]
        }));
        assert!(check_route(&no_peer, "corp").is_err());
        let no_groups: NetbirdRouteSpec =
            spec(serde_json::json!({"network": "10.0.0.0/8", "peer": "p", "groups": []}));
        refused::<()>(check_route(&no_groups, "corp"), "distribution group");
    }

    #[test]
    fn nameserver_groups() {
        let ns = |v: serde_json::Value| -> NetbirdNameserverGroupSpec { spec(v) };
        let ok = ns(
            serde_json::json!({"nameservers": [{"ip": "1.1.1.1"}], "groups": [{"name": "all"}], "primary": true}),
        );
        assert_eq!(check_nameserver_group(&ok), Ok(()));
        let none = ns(
            serde_json::json!({"nameservers": [], "groups": [{"name": "all"}], "primary": true}),
        );
        refused::<()>(check_nameserver_group(&none), "1 to 3");
        let not_ip = ns(
            serde_json::json!({"nameservers": [{"ip": "dns.example"}], "groups": [{"name": "all"}], "primary": true}),
        );
        refused::<()>(check_nameserver_group(&not_ip), "not an IP");
        let bad_domain = ns(
            serde_json::json!({"nameservers": [{"ip": "1.1.1.1"}], "groups": [{"name": "all"}], "domains": ["-bad-"]}),
        );
        assert!(check_nameserver_group(&bad_domain).is_err());
        let no_groups = ns(
            serde_json::json!({"nameservers": [{"ip": "1.1.1.1"}], "groups": [], "primary": true}),
        );
        refused::<()>(check_nameserver_group(&no_groups), "at least one group");
        let no_scope = ns(
            serde_json::json!({"nameservers": [{"ip": "1.1.1.1"}], "groups": [{"name": "all"}]}),
        );
        assert!(check_nameserver_group(&no_scope).is_err());
    }

    #[test]
    fn networks() {
        let net = |v: serde_json::Value| -> NetbirdNetworkSpec { spec(v) };
        let ok = net(serde_json::json!({
            "resources": [{"name": "db", "address": "10.0.0.1", "groups": [{"name": "dbs"}]}],
            "routers": [{"name": "gw", "peerGroups": [{"name": "gw"}]}],
        }));
        assert_eq!(check_network(&ok), Ok(()));
        assert_eq!(groups_of_network(&ok).len(), 2);
        let twice = net(serde_json::json!({"resources": [
            {"name": "db", "address": "10.0.0.1"}, {"name": "db", "address": "10.0.0.2"}]}));
        refused::<()>(check_network(&twice), "used twice");
        let bad =
            net(serde_json::json!({"resources": [{"name": "db", "address": "not an address!"}]}));
        assert!(check_network(&bad).is_err());
        let routers = net(
            serde_json::json!({"routers": [{"name": "r", "peer": "a"}, {"name": "r", "peer": "b"}]}),
        );
        refused::<()>(check_network(&routers), "used twice");
        let both = net(
            serde_json::json!({"routers": [{"name": "r", "peer": "a", "peerGroups": [{"name": "gw"}]}]}),
        );
        assert!(check_network(&both).is_err());
    }

    #[test]
    fn setup_keys_account_settings_and_identity_providers() {
        let key: NetbirdSetupKeySpec =
            spec(serde_json::json!({"secretTargets": [{"name": "k", "key": ""}]}));
        refused::<()>(check_setup_key(&key), "can't be empty");
        let twice: NetbirdSetupKeySpec = spec(serde_json::json!({"secretTargets": [
            {"name": "k", "key": "A"}, {"name": "k", "key": "B"}]}));
        refused::<()>(check_setup_key(&twice), "used twice");
        let settings = |v: serde_json::Value| -> NetbirdAccountSettingsSpec { spec(v) };
        assert_eq!(
            check_account_settings(&settings(serde_json::json!({
                "networkRange": "100.64.0.0/16", "dnsDomain": "vpn.example",
                "peerLoginExpiration": {"enabled": true, "duration": 86400}
            }))),
            Ok(())
        );
        assert!(
            check_account_settings(&settings(serde_json::json!({"networkRange": "nope"}))).is_err()
        );
        assert!(
            check_account_settings(&settings(serde_json::json!({"dnsDomain": "-x-"}))).is_err()
        );
        refused::<()>(
            check_account_settings(&settings(serde_json::json!({
                "peerInactivityExpiration": {"enabled": true, "duration": 60}
            }))),
            "3600",
        );
        let idp: NetbirdIdentityProviderSpec = spec(serde_json::json!({
            "type": "oidc", "issuer": "http://sso.example.com",
            "clientIdSecretRef": {"namespace": "a", "name": "b", "key": "c"},
            "clientSecretRef": {"namespace": "a", "name": "b", "key": "d"},
        }));
        refused::<()>(check_identity_provider(&idp), "https://");
    }
}
