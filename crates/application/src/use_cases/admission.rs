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
        validate::exactly_one(
            ("sources", !rule.sources.is_empty()),
            ("sourceResource", rule.source_resource.is_some()),
        )?;
        validate::exactly_one(
            ("destinations", !rule.destinations.is_empty()),
            ("destinationResource", rule.destination_resource.is_some()),
        )?;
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
    let mut keys = std::collections::BTreeSet::new();
    for (i, router) in spec.routers.iter().enumerate() {
        if !keys.insert(router.key(i)) {
            return Err(format!("router name {:?} is used twice", router.key(i)));
        }
        validate::exactly_one(
            ("peer", router.peer.is_some()),
            ("peerGroups", !router.peer_groups.is_empty()),
        )?;
    }
    Ok(())
}

pub fn check_setup_key(spec: &NetbirdSetupKeySpec) -> Result<(), String> {
    if spec.secret_targets.iter().any(|t| t.key.is_empty()) {
        return Err("a secret target's key can't be empty".into());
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
/// policy's destinations and SSH groups (its sources are free).
pub fn groups_of_policy(spec: &NetbirdPolicySpec) -> Vec<&GroupRef> {
    spec.rules
        .iter()
        .flat_map(|r| {
            r.destinations
                .iter()
                .chain(r.authorized_groups.iter().map(|a| &a.group))
        })
        .collect()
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

    fn policy(rule: serde_json::Value) -> NetbirdPolicySpec {
        serde_json::from_value(serde_json::json!({ "rules": [rule] })).unwrap()
    }

    #[test]
    fn policy_rules() {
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
}
