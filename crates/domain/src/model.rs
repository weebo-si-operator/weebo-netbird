//! The NetBird objects as the operator owns them: only the fields a CR
//! sets, group references already resolved to NetBird ids. The gateway
//! reads a remote object into the same shape, and [`drift`] compares the
//! two the way NetBird stores them (lists it treats as sets compared as
//! sets, a rule list by rule name, D8).

use std::collections::BTreeMap;

use weebo_kit_domain::drift::same_set;

use crate::Drift;

/// Which collection of the API an object lives in. Network resources and
/// routers live under their network.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Group,
    SetupKey,
    Policy,
    Route,
    NameserverGroup,
    Network,
    NetworkResource { network: String },
    NetworkRouter { network: String },
    IdentityProvider,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Group => "group",
            Kind::SetupKey => "setup key",
            Kind::Policy => "policy",
            Kind::Route => "route",
            Kind::NameserverGroup => "nameserver group",
            Kind::Network => "network",
            Kind::NetworkResource { .. } => "network resource",
            Kind::NetworkRouter { .. } => "network router",
            Kind::IdentityProvider => "identity provider",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupKeyType {
    Reusable,
    OneOff,
}

impl SetupKeyType {
    pub const fn wire(self) -> &'static str {
        match self {
            SetupKeyType::Reusable => "reusable",
            SetupKeyType::OneOff => "one-off",
        }
    }
}

/// A setup key. Only `auto_groups` and `revoked` (towards `true`) can be
/// updated: every other difference needs a new key (D10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupKey {
    pub name: String,
    pub key_type: SetupKeyType,
    /// Seconds; `0` never expires. Read back: `None` (NetBird keeps the
    /// expiry date only), see [`SetupKey::never_expires`].
    pub expires_in: Option<u64>,
    pub never_expires: bool,
    /// `0`: unlimited. NetBird stores `1` for a one-off key.
    pub usage_limit: u64,
    pub ephemeral: bool,
    pub allow_extra_dns_labels: bool,
    pub auto_groups: Vec<String>,
    pub revoked: bool,
    /// Read back only: the first 5 characters of the key (D27).
    pub prefix: Option<String>,
    /// Read back only: NetBird's `state` (`valid`, `revoked`, `expired`,
    /// `overused` once its uses are spent).
    pub state: Option<String>,
}

/// What a setup key's spec changes against the key NetBird holds.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SetupKeyChanges {
    /// Fields `PUT` updates.
    pub update: Drift,
    /// Fields only a new key can change.
    pub recreate: Drift,
}

/// D10: `expires_in` is compared with the value the key was created with
/// (`created_with`, from the CR's status), when known; else only "never
/// expires" against "expires".
pub fn setup_key_changes(
    desired: &SetupKey,
    remote: &SetupKey,
    created_with: Option<u64>,
) -> SetupKeyChanges {
    let mut changes = SetupKeyChanges::default();
    let update = &mut changes.update;
    update.note(
        "autoGroups",
        !same_set(&desired.auto_groups, &remote.auto_groups),
    );
    update.note("revoked", desired.revoked && !remote.revoked);
    let recreate = &mut changes.recreate;
    recreate.note("revoked", !desired.revoked && remote.revoked);
    recreate.note("name", desired.name != remote.name);
    recreate.note("type", desired.key_type != remote.key_type);
    recreate.note("ephemeral", desired.ephemeral != remote.ephemeral);
    recreate.note(
        "allowExtraDnsLabels",
        desired.allow_extra_dns_labels != remote.allow_extra_dns_labels,
    );
    // A one-off key is stored with a limit of 1, whatever was sent.
    recreate.note(
        "usageLimit",
        desired.key_type == SetupKeyType::Reusable && desired.usage_limit != remote.usage_limit,
    );
    let expiry_changed = match (desired.expires_in, created_with) {
        (Some(wanted), Some(created)) => wanted != created,
        _ => desired.never_expires != remote.never_expires,
    };
    recreate.note("expiresIn", expiry_changed);
    changes
}

/// D27: whether `value` (a target's) starts with the prefix NetBird shows
/// for the key (`C34FD****`). Proves little (one collision in a million),
/// catches a swapped path or a wrong `remoteId`.
pub fn matches_prefix(value: &str, masked: &str) -> bool {
    let prefix = masked.trim_end_matches('*');
    !prefix.is_empty() && value.starts_with(prefix)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Accept,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    All,
    Tcp,
    Udp,
    Icmp,
    NetbirdSsh,
}

impl Protocol {
    /// Ports and port ranges are only accepted with TCP and UDP (NetBird
    /// refuses them with `all` and `icmp`, `422`).
    pub const fn takes_ports(self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Udp)
    }
}

/// A network resource as a rule's source or destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRef {
    pub id: String,
    /// `host`, `subnet` or `domain`.
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub action: Action,
    pub bidirectional: bool,
    pub protocol: Protocol,
    pub ports: Vec<String>,
    pub port_ranges: Vec<(u16, u16)>,
    pub sources: Vec<String>,
    pub destinations: Vec<String>,
    pub source_resource: Option<ResourceRef>,
    pub destination_resource: Option<ResourceRef>,
    /// `netbird-ssh`: group id → local users. Empty: none.
    pub authorized_groups: BTreeMap<String, Vec<String>>,
}

impl PolicyRule {
    fn same(&self, other: &Self) -> bool {
        self.name == other.name
            && self.description == other.description
            && self.enabled == other.enabled
            && self.action == other.action
            && self.bidirectional == other.bidirectional
            && self.protocol == other.protocol
            && same_set(&self.ports, &other.ports)
            && same_set(&self.port_ranges, &other.port_ranges)
            && same_set(&self.sources, &other.sources)
            && same_set(&self.destinations, &other.destinations)
            && self.source_resource == other.source_resource
            && self.destination_resource == other.destination_resource
            && self.authorized_groups.len() == other.authorized_groups.len()
            && self.authorized_groups.iter().all(|(g, users)| {
                other
                    .authorized_groups
                    .get(g)
                    .is_some_and(|o| same_set(users, o))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub rules: Vec<PolicyRule>,
    /// Posture check ids. `None`: not owned, NetBird's kept as they are.
    pub source_posture_checks: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub description: String,
    pub network_id: String,
    pub enabled: bool,
    /// A peer id, or empty with `peer_groups`.
    pub peer: String,
    pub peer_groups: Vec<String>,
    /// A CIDR, or empty with `domains` (NetBird then reads back a
    /// placeholder, ignored).
    pub network: String,
    pub domains: Vec<String>,
    pub metric: u16,
    pub masquerade: bool,
    pub groups: Vec<String>,
    pub access_control_groups: Vec<String>,
    pub keep_route: bool,
    pub skip_auto_apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nameserver {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameserverGroup {
    pub name: String,
    pub description: String,
    /// In order: the first answers first.
    pub nameservers: Vec<Nameserver>,
    pub enabled: bool,
    pub groups: Vec<String>,
    pub primary: bool,
    pub domains: Vec<String>,
    pub search_domains_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkResource {
    pub name: String,
    pub description: String,
    pub address: String,
    pub enabled: bool,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRouter {
    pub peer: String,
    pub peer_groups: Vec<String>,
    pub metric: u16,
    pub masquerade: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProvider {
    pub idp_type: String,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    /// Write-only: sent on every write, never read back (`None`), so never
    /// compared here — the CR's status keeps a hash of the value sent.
    pub client_secret: Option<String>,
}

/// A remote object, any kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    Group(Group),
    SetupKey(SetupKey),
    Policy(Policy),
    Route(Route),
    NameserverGroup(NameserverGroup),
    Network(Network),
    NetworkResource(NetworkResource),
    NetworkRouter(NetworkRouter),
    IdentityProvider(IdentityProvider),
}

impl Object {
    /// The name NetBird shows, for the kinds that have one.
    pub fn name(&self) -> Option<&str> {
        match self {
            Object::Group(o) => Some(&o.name),
            Object::SetupKey(o) => Some(&o.name),
            Object::Policy(o) => Some(&o.name),
            Object::NameserverGroup(o) => Some(&o.name),
            Object::Network(o) => Some(&o.name),
            Object::NetworkResource(o) => Some(&o.name),
            Object::IdentityProvider(o) => Some(&o.name),
            Object::Route(_) | Object::NetworkRouter(_) => None,
        }
    }
}

/// The fields of `remote` that don't hold their `desired` value. Setup
/// keys go through [`setup_key_changes`] instead (only some of their
/// fields can be updated).
pub fn drift(desired: &Object, remote: &Object) -> Drift {
    let mut d = Drift::default();
    match (desired, remote) {
        (Object::Group(a), Object::Group(b)) => d.note("displayName", a.name != b.name),
        (Object::SetupKey(a), Object::SetupKey(b)) => {
            let changes = setup_key_changes(a, b, None);
            for f in changes
                .update
                .fields()
                .iter()
                .chain(changes.recreate.fields())
            {
                d.note(f, true);
            }
        }
        (Object::Policy(a), Object::Policy(b)) => {
            d.note("displayName", a.name != b.name);
            d.note("description", a.description != b.description);
            d.note("enabled", a.enabled != b.enabled);
            d.note("rules", !same_rules(&a.rules, &b.rules));
            d.note(
                "sourcePostureChecks",
                a.source_posture_checks.as_ref().is_some_and(|want| {
                    !same_set(want, b.source_posture_checks.as_deref().unwrap_or_default())
                }),
            );
        }
        (Object::Route(a), Object::Route(b)) => {
            d.note("description", a.description != b.description);
            d.note("networkId", a.network_id != b.network_id);
            d.note("enabled", a.enabled != b.enabled);
            d.note("peer", a.peer != b.peer);
            d.note("peerGroups", !same_set(&a.peer_groups, &b.peer_groups));
            // A domain route reads back a placeholder network.
            d.note("network", a.domains.is_empty() && a.network != b.network);
            d.note("domains", !same_set(&a.domains, &b.domains));
            d.note("metric", a.metric != b.metric);
            d.note("masquerade", a.masquerade != b.masquerade);
            d.note("groups", !same_set(&a.groups, &b.groups));
            d.note(
                "accessControlGroups",
                !same_set(&a.access_control_groups, &b.access_control_groups),
            );
            d.note("keepRoute", a.keep_route != b.keep_route);
            d.note("skipAutoApply", a.skip_auto_apply != b.skip_auto_apply);
        }
        (Object::NameserverGroup(a), Object::NameserverGroup(b)) => {
            d.note("displayName", a.name != b.name);
            d.note("description", a.description != b.description);
            d.note("nameservers", a.nameservers != b.nameservers);
            d.note("enabled", a.enabled != b.enabled);
            d.note("groups", !same_set(&a.groups, &b.groups));
            d.note("primary", a.primary != b.primary);
            d.note("domains", !same_set(&a.domains, &b.domains));
            d.note(
                "searchDomainsEnabled",
                a.search_domains_enabled != b.search_domains_enabled,
            );
        }
        (Object::Network(a), Object::Network(b)) => {
            d.note("displayName", a.name != b.name);
            d.note("description", a.description != b.description);
        }
        (Object::NetworkResource(a), Object::NetworkResource(b)) => {
            d.note("name", a.name != b.name);
            d.note("description", a.description != b.description);
            d.note("address", host_cidr(&a.address) != host_cidr(&b.address));
            d.note("enabled", a.enabled != b.enabled);
            d.note("groups", !same_set(&a.groups, &b.groups));
        }
        (Object::NetworkRouter(a), Object::NetworkRouter(b)) => {
            d.note("peer", a.peer != b.peer);
            d.note("peerGroups", !same_set(&a.peer_groups, &b.peer_groups));
            d.note("metric", a.metric != b.metric);
            d.note("masquerade", a.masquerade != b.masquerade);
            d.note("enabled", a.enabled != b.enabled);
        }
        (Object::IdentityProvider(a), Object::IdentityProvider(b)) => {
            d.note("type", a.idp_type != b.idp_type);
            d.note("displayName", a.name != b.name);
            d.note("issuer", a.issuer != b.issuer);
            d.note("clientId", a.client_id != b.client_id);
        }
        _ => d.note("kind", true),
    }
    d
}

/// D8: the rules compared as a list ordered by name.
fn same_rules(a: &[PolicyRule], b: &[PolicyRule]) -> bool {
    let sorted = |rules: &[PolicyRule]| {
        let mut rules: Vec<PolicyRule> = rules.to_vec();
        rules.sort_by(|x, y| x.name.cmp(&y.name));
        rules
    };
    let (a, b) = (sorted(a), sorted(b));
    a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| x.same(y))
}

/// The account settings a `NetbirdAccountSettings` sets. `None`: no
/// opinion, never written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountSettings {
    pub network_range: Option<String>,
    pub dns_domain: Option<String>,
    pub peer_login_expiration_enabled: Option<bool>,
    pub peer_login_expiration: Option<u64>,
    pub peer_inactivity_expiration_enabled: Option<bool>,
    pub peer_inactivity_expiration: Option<u64>,
    pub jwt_groups_enabled: Option<bool>,
    pub jwt_groups_claim_name: Option<String>,
    pub jwt_allow_groups: Option<Vec<String>>,
    pub groups_propagation_enabled: Option<bool>,
    pub lazy_connection_enabled: Option<bool>,
    pub auto_update_version: Option<String>,
    pub regular_users_view_blocked: Option<bool>,
    pub routing_peer_dns_resolution_enabled: Option<bool>,
}

/// The fields of `desired` the account doesn't hold: `desired` keeps only
/// those (what an update overlays on the settings read), the others
/// cleared.
pub fn account_drift(desired: &mut AccountSettings, remote: &AccountSettings) -> Drift {
    let mut d = Drift::default();
    d.keep_opt(
        "networkRange",
        &mut desired.network_range,
        &remote.network_range,
    );
    d.keep_opt("dnsDomain", &mut desired.dns_domain, &remote.dns_domain);
    d.keep_opt(
        "peerLoginExpiration.enabled",
        &mut desired.peer_login_expiration_enabled,
        &remote.peer_login_expiration_enabled,
    );
    d.keep_opt(
        "peerLoginExpiration.duration",
        &mut desired.peer_login_expiration,
        &remote.peer_login_expiration,
    );
    d.keep_opt(
        "peerInactivityExpiration.enabled",
        &mut desired.peer_inactivity_expiration_enabled,
        &remote.peer_inactivity_expiration_enabled,
    );
    d.keep_opt(
        "peerInactivityExpiration.duration",
        &mut desired.peer_inactivity_expiration,
        &remote.peer_inactivity_expiration,
    );
    d.keep_opt(
        "jwtGroups.enabled",
        &mut desired.jwt_groups_enabled,
        &remote.jwt_groups_enabled,
    );
    d.keep_opt(
        "jwtGroups.claimName",
        &mut desired.jwt_groups_claim_name,
        &remote.jwt_groups_claim_name,
    );
    d.keep_with(
        "jwtGroups.allowGroups",
        &mut desired.jwt_allow_groups,
        &remote.jwt_allow_groups,
        |a, b| same_set(a, b.as_deref().unwrap_or_default()),
    );
    d.keep_opt(
        "groupsPropagation",
        &mut desired.groups_propagation_enabled,
        &remote.groups_propagation_enabled,
    );
    d.keep_opt(
        "lazyConnection",
        &mut desired.lazy_connection_enabled,
        &remote.lazy_connection_enabled,
    );
    d.keep_opt(
        "autoUpdateVersion",
        &mut desired.auto_update_version,
        &remote.auto_update_version,
    );
    d.keep_opt(
        "regularUsersViewBlocked",
        &mut desired.regular_users_view_blocked,
        &remote.regular_users_view_blocked,
    );
    d.keep_opt(
        "routingPeerDnsResolution",
        &mut desired.routing_peer_dns_resolution_enabled,
        &remote.routing_peer_dns_resolution_enabled,
    );
    d
}

/// An address as NetBird stores it: a bare IP becomes `/32` or `/128`
/// (live, 0.84.1).
fn host_cidr(address: &str) -> std::borrow::Cow<'_, str> {
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => format!("{address}/32").into(),
        Ok(std::net::IpAddr::V6(_)) => format!("{address}/128").into(),
        Err(_) => address.into(),
    }
}

/// A CIDR as NetBird stores it: host bits cleared, the address in its
/// canonical form (`10.0.0.5/24` → `10.0.0.0/24`, `fd00:0::/64` →
/// `fd00::/64`). Sent and compared in this form, a CR written otherwise
/// never drifts forever. Anything else is returned as is.
pub fn canonical_cidr(value: &str) -> String {
    let Some((ip, len)) = value.split_once('/') else {
        return value.to_string();
    };
    let (Ok(ip), Ok(len)) = (ip.parse::<std::net::IpAddr>(), len.parse::<u32>()) else {
        return value.to_string();
    };
    let ip = match ip {
        std::net::IpAddr::V4(v4) => {
            let mask = u32::MAX
                .checked_shl(32_u32.saturating_sub(len))
                .unwrap_or(0);
            std::net::IpAddr::from(std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        std::net::IpAddr::V6(v6) => {
            let mask = u128::MAX
                .checked_shl(128_u32.saturating_sub(len))
                .unwrap_or(0);
            std::net::IpAddr::from(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    format!("{ip}/{len}")
}

/// A domain as DNS compares it: lowercase, no trailing dot.
pub fn canonical_domain(value: &str) -> String {
    value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase()
}

/// An IP in its canonical form; anything else as is.
pub fn canonical_ip(value: &str) -> String {
    value
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| value.to_string(), |ip| ip.to_string())
}

/// A network resource's address in canonical form: a CIDR, an IP or a
/// domain.
pub fn canonical_address(value: &str) -> String {
    if value.contains('/') {
        canonical_cidr(value)
    } else if value.parse::<std::net::IpAddr>().is_ok() {
        canonical_ip(value)
    } else {
        canonical_domain(value)
    }
}

/// The type NetBird gives a network resource from its address: `host` (an
/// IP, or a /32 or /128), `subnet` (a CIDR) or `domain`.
pub fn resource_type(address: &str) -> &'static str {
    match address.split_once('/') {
        Some((_, "32" | "128")) => "host",
        Some(_) => "subnet",
        None if address.parse::<std::net::IpAddr>().is_ok() => "host",
        None => "domain",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SetupKey {
        SetupKey {
            name: "rift-ci".into(),
            key_type: SetupKeyType::Reusable,
            expires_in: Some(0),
            never_expires: true,
            usage_limit: 0,
            ephemeral: true,
            allow_extra_dns_labels: false,
            auto_groups: vec!["g1".into(), "g2".into()],
            revoked: false,
            prefix: None,
            state: None,
        }
    }

    fn read_back(key: &SetupKey) -> SetupKey {
        SetupKey {
            expires_in: None,
            prefix: Some("C34FD".into()),
            ..key.clone()
        }
    }

    #[test]
    fn a_setup_key_read_back_in_another_order_is_in_sync() {
        let mut remote = read_back(&key());
        remote.auto_groups.reverse();
        assert_eq!(
            setup_key_changes(&key(), &remote, Some(0)),
            SetupKeyChanges::default()
        );
    }

    #[test]
    fn groups_and_revocation_update_the_rest_recreates() {
        let remote = read_back(&key());
        let mut desired = key();
        desired.auto_groups.pop();
        desired.revoked = true;
        let changes = setup_key_changes(&desired, &remote, Some(0));
        assert_eq!(changes.update.fields(), ["autoGroups", "revoked"]);
        assert!(changes.recreate.is_empty());

        let mut desired = key();
        desired.ephemeral = false;
        desired.expires_in = Some(3600);
        desired.never_expires = false;
        let changes = setup_key_changes(&desired, &remote, Some(0));
        assert_eq!(changes.recreate.fields(), ["ephemeral", "expiresIn"]);

        // A revoked key can't be un-revoked: only a new key can.
        let mut revoked = remote.clone();
        revoked.revoked = true;
        let changes = setup_key_changes(&key(), &revoked, Some(0));
        assert_eq!(changes.recreate.fields(), ["revoked"]);
    }

    #[test]
    fn an_imported_key_compares_its_expiry_loosely() {
        let remote = read_back(&key());
        assert!(setup_key_changes(&key(), &remote, None).recreate.is_empty());
        let mut expiring = key();
        expiring.expires_in = Some(86400);
        expiring.never_expires = false;
        assert_eq!(
            setup_key_changes(&expiring, &remote, None)
                .recreate
                .fields(),
            ["expiresIn"]
        );
    }

    #[test]
    fn a_one_off_key_ignores_the_limit_netbird_stores() {
        let mut desired = key();
        desired.key_type = SetupKeyType::OneOff;
        let mut remote = read_back(&desired);
        remote.usage_limit = 1;
        assert!(
            setup_key_changes(&desired, &remote, Some(0))
                .recreate
                .is_empty()
        );
    }

    #[test]
    fn the_prefix_is_compared_without_its_mask() {
        assert!(matches_prefix(
            "C34FD245-E2A0-485B-894B-F75A78B15276",
            "C34FD****"
        ));
        assert!(!matches_prefix(
            "F7681534-DAD8-4AC6-B5DB-101D1E6C71EE",
            "C34FD****"
        ));
        assert!(!matches_prefix("anything", "****"));
    }

    fn rule(name: &str) -> PolicyRule {
        PolicyRule {
            name: name.into(),
            description: String::new(),
            enabled: true,
            action: Action::Accept,
            bidirectional: false,
            protocol: Protocol::Tcp,
            ports: vec!["9000".into()],
            port_ranges: vec![],
            sources: vec!["a".into(), "b".into()],
            destinations: vec!["c".into()],
            source_resource: None,
            destination_resource: None,
            authorized_groups: BTreeMap::new(),
        }
    }

    #[test]
    fn rules_are_compared_by_name_their_groups_as_sets() {
        let desired = Object::Policy(Policy {
            name: "p".into(),
            description: String::new(),
            enabled: true,
            rules: vec![rule("b"), rule("a")],
            source_posture_checks: None,
        });
        let mut reordered = rule("a");
        reordered.sources.reverse();
        let remote = Object::Policy(Policy {
            name: "p".into(),
            description: String::new(),
            enabled: true,
            rules: vec![reordered, rule("b")],
            source_posture_checks: None,
        });
        assert!(drift(&desired, &remote).is_empty());
        let mut changed = rule("b");
        changed.ports = vec!["9001".into()];
        let remote = Object::Policy(Policy {
            name: "p".into(),
            description: String::new(),
            enabled: true,
            rules: vec![rule("a"), changed],
            source_posture_checks: None,
        });
        assert_eq!(drift(&desired, &remote).fields(), ["rules"]);
    }

    #[test]
    fn posture_checks_are_compared_only_when_owned() {
        let policy = |checks: Option<&[&str]>| {
            Object::Policy(Policy {
                name: "p".into(),
                description: String::new(),
                enabled: true,
                rules: vec![rule("a")],
                source_posture_checks: checks.map(|c| c.iter().map(|s| s.to_string()).collect()),
            })
        };
        let remote = policy(Some(&["pc1", "pc2"]));
        assert!(drift(&policy(None), &remote).is_empty());
        assert!(drift(&policy(Some(&["pc2", "pc1"])), &remote).is_empty());
        assert_eq!(
            drift(&policy(Some(&[])), &remote).fields(),
            ["sourcePostureChecks"]
        );
        assert_eq!(
            drift(&policy(Some(&["pc1"])), &policy(Some(&[]))).fields(),
            ["sourcePostureChecks"]
        );
    }

    fn route() -> Route {
        Route {
            description: "exit".into(),
            network_id: "exit-node".into(),
            enabled: true,
            peer: String::new(),
            peer_groups: vec!["g1".into()],
            network: String::new(),
            domains: vec!["a.example".into()],
            metric: 9999,
            masquerade: true,
            groups: vec!["g2".into()],
            access_control_groups: vec![],
            keep_route: true,
            skip_auto_apply: false,
        }
    }

    #[test]
    fn a_domain_route_ignores_the_placeholder_network() {
        let remote = Route {
            network: "192.0.2.0/32".into(),
            ..route()
        };
        assert!(drift(&Object::Route(route()), &Object::Route(remote.clone())).is_empty());
        let mut skip = remote;
        skip.skip_auto_apply = true;
        assert_eq!(
            drift(&Object::Route(route()), &Object::Route(skip)).fields(),
            ["skipAutoApply"]
        );
    }

    #[test]
    fn values_are_put_in_the_form_netbird_stores() {
        assert_eq!(canonical_cidr("10.0.0.5/24"), "10.0.0.0/24");
        assert_eq!(canonical_cidr("10.0.0.5/32"), "10.0.0.5/32");
        assert_eq!(canonical_cidr("10.1.2.3/0"), "0.0.0.0/0");
        assert_eq!(canonical_cidr("FD00:0:0::1/64"), "fd00::/64");
        assert_eq!(canonical_cidr("::1/128"), "::1/128");
        assert_eq!(canonical_cidr("not a cidr"), "not a cidr");
        assert_eq!(canonical_domain("Example.COM."), "example.com");
        assert_eq!(canonical_domain("*.Example.com"), "*.example.com");
        assert_eq!(canonical_ip("2001:DB8:0::1"), "2001:db8::1");
        assert_eq!(canonical_address("192.168.1.10"), "192.168.1.10");
        assert_eq!(canonical_address("192.168.1.10/16"), "192.168.0.0/16");
        assert_eq!(canonical_address("NAS.lan."), "nas.lan");
    }

    #[test]
    fn account_settings_only_compare_what_the_cr_sets() {
        let remote = AccountSettings {
            network_range: Some("100.64.0.0/16".into()),
            dns_domain: Some("batleforc.int".into()),
            jwt_allow_groups: Some(vec!["b".into(), "a".into()]),
            lazy_connection_enabled: Some(true),
            ..Default::default()
        };
        let mut same = AccountSettings {
            network_range: Some("100.64.0.0/16".into()),
            jwt_allow_groups: Some(vec!["a".into(), "b".into()]),
            ..Default::default()
        };
        assert!(account_drift(&mut same, &remote).is_empty());
        assert_eq!(same, AccountSettings::default());
        let mut changed = AccountSettings {
            dns_domain: Some("weebo.int".into()),
            lazy_connection_enabled: Some(true),
            ..Default::default()
        };
        assert_eq!(account_drift(&mut changed, &remote).fields(), ["dnsDomain"]);
        assert_eq!(
            changed,
            AccountSettings {
                dns_domain: Some("weebo.int".into()),
                ..Default::default()
            }
        );
    }
}
