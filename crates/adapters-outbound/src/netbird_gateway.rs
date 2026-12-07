//! [`NetbirdGateway`]: the `RemoteGateway` port over `netbird-client`.
//! Writes are read-modify-write (D9): NetBird's `PUT` replaces the whole
//! object, so the object is read, the fields the operator owns set, and
//! everything else sent back as read (unknown fields included).
//!
//! Every failure maps onto a [`GatewayError`]: it decides the reason code
//! the CR shows.

use application::ports::{Created, GatewayError, Named, NewToken, RemoteGateway, Token};
use domain::model::{
    AccountSettings, Action, Group, IdentityProvider, Kind, Nameserver, NameserverGroup, Network,
    NetworkResource, NetworkRouter, Object, Policy, PolicyRule, Protocol, ResourceRef, Route,
    SetupKey, SetupKeyType,
};
use netbird_client::{Client, Error, models as m};

/// A setup key that never expires reads back with this date.
const NEVER: &str = "0001-01-01T00:00:00Z";

/// What a creation answers, as far as the operator reads it.
#[derive(serde::Deserialize)]
struct WithId {
    id: Option<String>,
}

/// What a setup key's creation answers, as far as the operator reads it:
/// the rest of the key is read back later, a field NetBird changes there
/// must not lose the value of a key it created.
#[derive(serde::Deserialize)]
struct CreatedKey {
    id: Option<String>,
    key: Option<String>,
}

/// An object of a list, by id and name.
#[derive(serde::Deserialize)]
struct Listed {
    id: Option<String>,
    #[serde(default)]
    name: String,
}

pub struct NetbirdGateway {
    client: Client,
}

impl NetbirdGateway {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

/// The error of a call on `what`.
fn error(what: &str, e: Error) -> GatewayError {
    let message = format!("{what}: {e}");
    match e {
        Error::Transport(_) => GatewayError::Unavailable(message),
        Error::Decode(_) => GatewayError::Api(message),
        Error::Status { status, .. } => match status {
            401 | 403 => GatewayError::Rejected(message),
            404 => GatewayError::NotFound(message),
            409 => GatewayError::Conflict(message),
            400 | 412 | 422 => GatewayError::Refused(message),
            429 => GatewayError::RateLimited(message),
            502..=504 => GatewayError::Unavailable(message),
            _ => GatewayError::Api(message),
        },
    }
}

/// The collection `kind` lives in.
fn path(kind: &Kind) -> Vec<&str> {
    match kind {
        Kind::Group => vec!["groups"],
        Kind::SetupKey => vec!["setup-keys"],
        Kind::Policy => vec!["policies"],
        Kind::Route => vec!["routes"],
        Kind::NameserverGroup => vec!["dns", "nameservers"],
        Kind::Network => vec!["networks"],
        Kind::NetworkResource { network } => vec!["networks", network, "resources"],
        Kind::NetworkRouter { network } => vec!["networks", network, "routers"],
        Kind::IdentityProvider => vec!["identity-providers"],
    }
}

fn with<'a>(mut segments: Vec<&'a str>, id: &'a str) -> Vec<&'a str> {
    segments.push(id);
    segments
}

fn ids(v: &[String]) -> m::Ids {
    m::Ids(v.to_vec())
}

fn unix(rfc3339: &str) -> Option<i64> {
    rfc3339
        .parse::<jiff::Timestamp>()
        .ok()
        .map(|t| t.as_second())
        // Go's zero time: never.
        .filter(|s| *s > 0)
}

fn protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::All => "all",
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::NetbirdSsh => "netbird-ssh",
    }
}

fn protocol_of(p: &str) -> Protocol {
    match p {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        "netbird-ssh" => Protocol::NetbirdSsh,
        _ => Protocol::All,
    }
}

fn resource(r: &ResourceRef) -> m::Resource {
    m::Resource {
        id: r.id.clone(),
        kind: r.kind.clone(),
    }
}

fn resource_of(r: &m::Resource) -> ResourceRef {
    ResourceRef {
        id: r.id.clone(),
        kind: r.kind.clone(),
    }
}

/// The rules of `desired`, each keeping what NetBird holds of the rule of
/// the same name (its id, unknown fields).
fn rules(desired: &[PolicyRule], current: &[m::PolicyRule]) -> Vec<m::PolicyRule> {
    desired
        .iter()
        .map(|r| {
            let mut rule = current
                .iter()
                .find(|c| c.name == r.name)
                .cloned()
                .unwrap_or_default();
            rule.name.clone_from(&r.name);
            rule.description.clone_from(&r.description);
            rule.enabled = r.enabled;
            rule.action = match r.action {
                Action::Accept => "accept",
                Action::Drop => "drop",
            }
            .into();
            rule.bidirectional = r.bidirectional;
            rule.protocol = protocol(r.protocol).into();
            rule.ports.clone_from(&r.ports);
            rule.port_ranges = r
                .port_ranges
                .iter()
                .map(|(start, end)| m::PortRange {
                    start: *start,
                    end: *end,
                })
                .collect();
            rule.sources = ids(&r.sources);
            rule.destinations = ids(&r.destinations);
            rule.source_resource = r.source_resource.as_ref().map(resource);
            rule.destination_resource = r.destination_resource.as_ref().map(resource);
            rule.authorized_groups =
                (!r.authorized_groups.is_empty()).then(|| r.authorized_groups.clone());
            rule
        })
        .collect()
}

fn policy_of(p: m::Policy) -> Policy {
    Policy {
        source_posture_checks: Some(p.source_posture_checks.0),
        name: p.name,
        description: p.description,
        enabled: p.enabled,
        rules: p
            .rules
            .into_iter()
            .map(|r| PolicyRule {
                name: r.name,
                description: r.description,
                enabled: r.enabled,
                action: if r.action == "drop" {
                    Action::Drop
                } else {
                    Action::Accept
                },
                bidirectional: r.bidirectional,
                protocol: protocol_of(&r.protocol),
                ports: r.ports,
                port_ranges: r.port_ranges.iter().map(|p| (p.start, p.end)).collect(),
                sources: r.sources.0,
                destinations: r.destinations.0,
                source_resource: r.source_resource.as_ref().map(resource_of),
                destination_resource: r.destination_resource.as_ref().map(resource_of),
                authorized_groups: r.authorized_groups.unwrap_or_default(),
            })
            .collect(),
    }
}

fn setup_key_of(k: m::SetupKey) -> SetupKey {
    SetupKey {
        name: k.name,
        key_type: if k.key_type == "one-off" {
            SetupKeyType::OneOff
        } else {
            SetupKeyType::Reusable
        },
        expires_in: None,
        never_expires: k.expires.is_empty() || k.expires == NEVER,
        usage_limit: k.usage_limit,
        ephemeral: k.ephemeral,
        allow_extra_dns_labels: k.allow_extra_dns_labels,
        auto_groups: k.auto_groups.0,
        revoked: k.revoked,
        prefix: Some(k.key),
        state: Some(k.state).filter(|s| !s.is_empty()),
    }
}

fn route_of(r: m::Route) -> Route {
    Route {
        description: r.description,
        network_id: r.network_id,
        enabled: r.enabled,
        peer: r.peer,
        peer_groups: r.peer_groups.0,
        network: r.network,
        domains: r.domains,
        metric: r.metric,
        masquerade: r.masquerade,
        groups: r.groups.0,
        access_control_groups: r.access_control_groups.0,
        keep_route: r.keep_route,
        skip_auto_apply: r.skip_auto_apply,
    }
}

fn set_route(r: &mut m::Route, d: &Route) {
    r.description.clone_from(&d.description);
    r.network_id.clone_from(&d.network_id);
    r.enabled = d.enabled;
    r.peer.clone_from(&d.peer);
    r.peer_groups = ids(&d.peer_groups);
    r.network.clone_from(&d.network);
    r.domains.clone_from(&d.domains);
    r.metric = d.metric;
    r.masquerade = d.masquerade;
    r.groups = ids(&d.groups);
    r.access_control_groups = ids(&d.access_control_groups);
    r.keep_route = d.keep_route;
    r.skip_auto_apply = d.skip_auto_apply;
}

fn nameserver_group_of(n: m::NameserverGroup) -> NameserverGroup {
    NameserverGroup {
        name: n.name,
        description: n.description,
        nameservers: n
            .nameservers
            .into_iter()
            .map(|s| Nameserver {
                ip: s.ip,
                port: s.port,
            })
            .collect(),
        enabled: n.enabled,
        groups: n.groups.0,
        primary: n.primary,
        domains: n.domains,
        search_domains_enabled: n.search_domains_enabled,
    }
}

fn set_nameserver_group(n: &mut m::NameserverGroup, d: &NameserverGroup) {
    n.name.clone_from(&d.name);
    n.description.clone_from(&d.description);
    n.nameservers = d
        .nameservers
        .iter()
        .map(|s| m::Nameserver {
            ip: s.ip.clone(),
            ns_type: "udp".into(),
            port: s.port,
        })
        .collect();
    n.enabled = d.enabled;
    n.groups = ids(&d.groups);
    n.primary = d.primary;
    n.domains.clone_from(&d.domains);
    n.search_domains_enabled = d.search_domains_enabled;
}

fn set_resource(r: &mut m::NetworkResource, d: &NetworkResource) {
    r.name.clone_from(&d.name);
    r.description.clone_from(&d.description);
    r.address.clone_from(&d.address);
    r.enabled = d.enabled;
    r.groups = ids(&d.groups);
}

fn set_router(r: &mut m::NetworkRouter, d: &NetworkRouter) {
    r.peer.clone_from(&d.peer);
    r.peer_groups = ids(&d.peer_groups);
    r.metric = d.metric;
    r.masquerade = d.masquerade;
    r.enabled = d.enabled;
}

fn set_identity_provider(i: &mut m::IdentityProvider, d: &IdentityProvider) {
    i.idp_type.clone_from(&d.idp_type);
    i.name.clone_from(&d.name);
    i.issuer.clone_from(&d.issuer);
    i.client_id.clone_from(&d.client_id);
    i.client_secret.clone_from(&d.client_secret);
}

fn account_of(s: &m::AccountSettings) -> AccountSettings {
    AccountSettings {
        network_range: s.network_range.clone(),
        dns_domain: s.dns_domain.clone(),
        peer_login_expiration_enabled: s.peer_login_expiration_enabled,
        peer_login_expiration: s.peer_login_expiration,
        peer_inactivity_expiration_enabled: s.peer_inactivity_expiration_enabled,
        peer_inactivity_expiration: s.peer_inactivity_expiration,
        jwt_groups_enabled: s.jwt_groups_enabled,
        jwt_groups_claim_name: s.jwt_groups_claim_name.clone(),
        jwt_allow_groups: s.jwt_allow_groups.clone(),
        groups_propagation_enabled: s.groups_propagation_enabled,
        lazy_connection_enabled: s.lazy_connection_enabled,
        auto_update_version: s.auto_update_version.clone(),
        regular_users_view_blocked: s.regular_users_view_blocked,
        routing_peer_dns_resolution_enabled: s.routing_peer_dns_resolution_enabled,
    }
}

/// Sets the `Some` fields of `d` on `s`.
fn set_account(s: &mut m::AccountSettings, d: &AccountSettings) {
    macro_rules! set {
        ($($f:ident),*) => { $( if d.$f.is_some() { s.$f.clone_from(&d.$f); } )* };
    }
    set!(
        network_range,
        dns_domain,
        peer_login_expiration_enabled,
        peer_login_expiration,
        peer_inactivity_expiration_enabled,
        peer_inactivity_expiration,
        jwt_groups_enabled,
        jwt_groups_claim_name,
        jwt_allow_groups,
        groups_propagation_enabled,
        lazy_connection_enabled,
        auto_update_version,
        regular_users_view_blocked,
        routing_peer_dns_resolution_enabled
    );
}

fn token_of(t: m::Token) -> Token {
    Token {
        expires_at: unix(&t.expiration_date),
        last_used: t.last_used.as_deref().and_then(unix),
        id: t.id,
        name: t.name,
    }
}

/// A creation answered without an id may still have created the object:
/// `Unavailable`, so the reconcile looks for it (D5) before creating again.
fn id_of(id: Option<String>, what: &str) -> Result<String, GatewayError> {
    id.ok_or_else(|| GatewayError::Unavailable(format!("{what}: NetBird returned no id")))
}

impl NetbirdGateway {
    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
    ) -> Result<T, GatewayError> {
        let what = segments.join("/");
        self.client.get(segments).await.map_err(|e| error(&what, e))
    }

    async fn get_opt<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
    ) -> Result<Option<T>, GatewayError> {
        let what = segments.join("/");
        self.client
            .get_opt(segments)
            .await
            .map_err(|e| error(&what, e))
    }

    async fn post<T: serde::de::DeserializeOwned, B: serde::Serialize>(
        &self,
        segments: &[&str],
        body: &B,
    ) -> Result<T, GatewayError> {
        let what = segments.join("/");
        self.client.post(segments, body).await.map_err(|e| match e {
            // The POST went through, its answer is unreadable: the object
            // may exist, handled as a lost answer (D5).
            Error::Decode(_) => GatewayError::Unavailable(format!("{what}: {e}")),
            e => error(&what, e),
        })
    }

    async fn put<B: serde::Serialize>(
        &self,
        segments: &[&str],
        body: &B,
    ) -> Result<(), GatewayError> {
        let what = segments.join("/");
        self.client
            .put::<serde_json::Value, B>(segments, body)
            .await
            .map(|_| ())
            .map_err(|e| error(&what, e))
    }

    /// Reads `id` for a write: gone is `NotFound`.
    async fn current<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
    ) -> Result<T, GatewayError> {
        self.get_opt(segments)
            .await?
            .ok_or_else(|| GatewayError::NotFound(segments.join("/")))
    }
}

#[async_trait::async_trait]
impl RemoteGateway for NetbirdGateway {
    async fn version(&self) -> Result<String, GatewayError> {
        self.client
            .version()
            .await
            .map(|v| v.management_current_version)
            .map_err(|e| error("instance/version", e))
    }

    async fn read(&self, kind: &Kind, id: &str) -> Result<Option<Object>, GatewayError> {
        let at = with(path(kind), id);
        Ok(match kind {
            Kind::Group => self
                .get_opt::<m::Group>(&at)
                .await?
                .map(|g| Object::Group(Group { name: g.name })),
            Kind::SetupKey => self
                .get_opt::<m::SetupKey>(&at)
                .await?
                .map(|k| Object::SetupKey(setup_key_of(k))),
            Kind::Policy => self
                .get_opt::<m::Policy>(&at)
                .await?
                .map(|p| Object::Policy(policy_of(p))),
            Kind::Route => self
                .get_opt::<m::Route>(&at)
                .await?
                .map(|r| Object::Route(route_of(r))),
            Kind::NameserverGroup => self
                .get_opt::<m::NameserverGroup>(&at)
                .await?
                .map(|n| Object::NameserverGroup(nameserver_group_of(n))),
            Kind::Network => self.get_opt::<m::Network>(&at).await?.map(|n| {
                Object::Network(Network {
                    name: n.name,
                    description: n.description,
                })
            }),
            Kind::NetworkResource { .. } => {
                self.get_opt::<m::NetworkResource>(&at).await?.map(|r| {
                    Object::NetworkResource(NetworkResource {
                        name: r.name,
                        description: r.description,
                        address: r.address,
                        enabled: r.enabled,
                        groups: r.groups.0,
                    })
                })
            }
            Kind::NetworkRouter { .. } => self.get_opt::<m::NetworkRouter>(&at).await?.map(|r| {
                Object::NetworkRouter(NetworkRouter {
                    peer: r.peer,
                    peer_groups: r.peer_groups.0,
                    metric: r.metric,
                    masquerade: r.masquerade,
                    enabled: r.enabled,
                })
            }),
            Kind::IdentityProvider => self.get_opt::<m::IdentityProvider>(&at).await?.map(|i| {
                Object::IdentityProvider(IdentityProvider {
                    idp_type: i.idp_type,
                    name: i.name,
                    issuer: i.issuer,
                    client_id: i.client_id,
                    client_secret: None,
                })
            }),
        })
    }

    async fn ids(&self, kind: &Kind) -> Result<Vec<String>, GatewayError> {
        let listed: Vec<WithId> = self.get(&path(kind)).await?;
        Ok(listed.into_iter().filter_map(|o| o.id).collect())
    }

    async fn named(&self, kind: &Kind) -> Result<Vec<Named>, GatewayError> {
        let listed: Vec<Listed> = self.get(&path(kind)).await?;
        Ok(listed
            .into_iter()
            .filter_map(|o| o.id.map(|id| Named { id, name: o.name }))
            .collect())
    }

    async fn create(&self, kind: &Kind, object: &Object) -> Result<Created, GatewayError> {
        let at = path(kind);
        let what = at.join("/");
        let id = |id: Option<String>| id_of(id, &what);
        let created = match object {
            Object::Group(g) => {
                let body = m::Group {
                    name: g.name.clone(),
                    ..Default::default()
                };
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::SetupKey(k) => {
                let body = m::SetupKeyCreate {
                    name: k.name.clone(),
                    key_type: k.key_type.wire().into(),
                    expires_in: k.expires_in.unwrap_or_default(),
                    auto_groups: k.auto_groups.clone(),
                    usage_limit: k.usage_limit,
                    ephemeral: k.ephemeral,
                    allow_extra_dns_labels: k.allow_extra_dns_labels,
                };
                let key: CreatedKey = self.post(&at, &body).await?;
                let created = Created {
                    id: id(key.id)?,
                    secret: Some(key.key.filter(|k| !k.is_empty()).ok_or_else(|| {
                        GatewayError::Unavailable(format!("{what}: NetBird returned no key"))
                    })?),
                };
                // Created revoked: NetBird has no such field at creation.
                if k.revoked {
                    let update = m::SetupKeyUpdate {
                        revoked: true,
                        auto_groups: k.auto_groups.clone(),
                    };
                    let key_at = with(at.clone(), &created.id);
                    if let Err(e) = self.put(&key_at, &update).await {
                        // Never a live key nobody records: deleted, or else
                        // returned so the reconcile records it and revokes
                        // it as a drift on its next pass.
                        if self.client.delete(&key_at).await.is_ok() {
                            return Err(e);
                        }
                    }
                }
                created
            }
            Object::Policy(p) => {
                let body = m::Policy {
                    name: p.name.clone(),
                    description: p.description.clone(),
                    enabled: p.enabled,
                    rules: rules(&p.rules, &[]),
                    source_posture_checks: ids(p
                        .source_posture_checks
                        .as_deref()
                        .unwrap_or_default()),
                    ..Default::default()
                };
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::Route(r) => {
                let mut body = m::Route::default();
                set_route(&mut body, r);
                Created {
                    id: id(self.post::<WithId, _>(&at, &body.for_write()).await?.id)?,
                    secret: None,
                }
            }
            Object::NameserverGroup(n) => {
                let mut body = m::NameserverGroup::default();
                set_nameserver_group(&mut body, n);
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::Network(n) => {
                let body = m::Network {
                    name: n.name.clone(),
                    description: n.description.clone(),
                    ..Default::default()
                };
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::NetworkResource(r) => {
                let mut body = m::NetworkResource::default();
                set_resource(&mut body, r);
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::NetworkRouter(r) => {
                let mut body = m::NetworkRouter::default();
                set_router(&mut body, r);
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
            Object::IdentityProvider(i) => {
                let mut body = m::IdentityProvider::default();
                set_identity_provider(&mut body, i);
                Created {
                    id: id(self.post::<WithId, _>(&at, &body).await?.id)?,
                    secret: None,
                }
            }
        };
        Ok(created)
    }

    async fn update(&self, kind: &Kind, id: &str, object: &Object) -> Result<(), GatewayError> {
        let at = with(path(kind), id);
        match object {
            Object::Group(g) => {
                let mut current: m::Group = self.current(&at).await?;
                current.name.clone_from(&g.name);
                self.put(&at, &current).await
            }
            // Only these two can be updated (D10).
            Object::SetupKey(k) => {
                let update = m::SetupKeyUpdate {
                    revoked: k.revoked,
                    auto_groups: k.auto_groups.clone(),
                };
                self.put(&at, &update).await
            }
            Object::Policy(p) => {
                let mut current: m::Policy = self.current(&at).await?;
                current.name.clone_from(&p.name);
                current.description.clone_from(&p.description);
                current.enabled = p.enabled;
                current.rules = rules(&p.rules, &current.rules);
                // Not owned: sent back as read (D9).
                if let Some(checks) = &p.source_posture_checks {
                    current.source_posture_checks = ids(checks);
                }
                self.put(&at, &current).await
            }
            Object::Route(r) => {
                let mut current: m::Route = self.current(&at).await?;
                set_route(&mut current, r);
                self.put(&at, &current.for_write()).await
            }
            Object::NameserverGroup(n) => {
                let mut current: m::NameserverGroup = self.current(&at).await?;
                set_nameserver_group(&mut current, n);
                self.put(&at, &current).await
            }
            Object::Network(n) => {
                let mut current: m::Network = self.current(&at).await?;
                current.name.clone_from(&n.name);
                current.description.clone_from(&n.description);
                self.put(&at, &current).await
            }
            Object::NetworkResource(r) => {
                let mut current: m::NetworkResource = self.current(&at).await?;
                set_resource(&mut current, r);
                self.put(&at, &current).await
            }
            Object::NetworkRouter(r) => {
                let mut current: m::NetworkRouter = self.current(&at).await?;
                set_router(&mut current, r);
                self.put(&at, &current).await
            }
            Object::IdentityProvider(i) => {
                let mut current: m::IdentityProvider = self.current(&at).await?;
                set_identity_provider(&mut current, i);
                self.put(&at, &current).await
            }
        }
    }

    async fn delete(&self, kind: &Kind, id: &str) -> Result<(), GatewayError> {
        let at = with(path(kind), id);
        match self.client.delete(&at).await {
            Ok(()) => Ok(()),
            // A missing group answers 400 "… not found" (spike), the
            // other kinds 404.
            Err(Error::Status {
                status: 400,
                message,
            }) if *kind == Kind::Group && message.contains("not found") => {
                Err(GatewayError::NotFound(message))
            }
            Err(e) => Err(error(&at.join("/"), e)),
        }
    }

    async fn groups(&self) -> Result<Vec<Named>, GatewayError> {
        self.named(&Kind::Group).await
    }

    async fn peers(&self) -> Result<Vec<Named>, GatewayError> {
        let peers: Vec<m::Peer> = self.get(&["peers"]).await?;
        Ok(peers
            .into_iter()
            .map(|p| Named {
                id: p.id,
                name: p.name,
            })
            .collect())
    }

    async fn posture_checks(&self) -> Result<Vec<Named>, GatewayError> {
        let listed: Vec<Listed> = self.get(&["posture-checks"]).await?;
        Ok(listed
            .into_iter()
            .filter_map(|o| o.id.map(|id| Named { id, name: o.name }))
            .collect())
    }

    async fn account(&self) -> Result<(String, AccountSettings), GatewayError> {
        let accounts: Vec<m::Account> = self.get(&["accounts"]).await?;
        let account = accounts
            .into_iter()
            .next()
            .ok_or_else(|| GatewayError::Api("NetBird lists no account".into()))?;
        Ok((account.id, account_of(&account.settings)))
    }

    async fn update_account(
        &self,
        id: &str,
        settings: &AccountSettings,
    ) -> Result<(), GatewayError> {
        let accounts: Vec<m::Account> = self.get(&["accounts"]).await?;
        let mut account = accounts
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| GatewayError::NotFound(format!("account {id}")))?;
        set_account(&mut account.settings, settings);
        let body = m::AccountUpdate {
            settings: account.settings,
            onboarding: account.onboarding,
        };
        self.put(&["accounts", id], &body).await
    }

    async fn dns_disabled_groups(&self) -> Result<Vec<String>, GatewayError> {
        let dns: m::DnsSettings = self.get(&["dns", "settings"]).await?;
        Ok(dns.disabled_management_groups.0)
    }

    async fn set_dns_disabled_groups(&self, groups: &[String]) -> Result<(), GatewayError> {
        let mut dns: m::DnsSettings = self.get(&["dns", "settings"]).await?;
        dns.disabled_management_groups = ids(groups);
        self.put(&["dns", "settings"], &dns).await
    }

    /// `/api/users/current` answers 403 to a service user (spike): found
    /// by name instead.
    async fn service_user(&self, name: &str) -> Result<Option<String>, GatewayError> {
        let users: Vec<m::User> = self.get(&["users"]).await?;
        Ok(users
            .into_iter()
            .find(|u| u.is_service_user && u.name == name)
            .map(|u| u.id))
    }

    async fn tokens(&self, user: &str) -> Result<Vec<Token>, GatewayError> {
        let tokens: Vec<m::Token> = self.get(&["users", user, "tokens"]).await?;
        Ok(tokens.into_iter().map(token_of).collect())
    }

    async fn create_token(
        &self,
        user: &str,
        name: &str,
        days: u32,
    ) -> Result<NewToken, GatewayError> {
        let body = m::TokenCreate {
            name: name.into(),
            expires_in: days,
        };
        let created: m::TokenCreated = self.post(&["users", user, "tokens"], &body).await?;
        Ok(NewToken {
            token: token_of(created.personal_access_token),
            plain: created.plain_token,
        })
    }

    async fn delete_token(&self, user: &str, id: &str) -> Result<(), GatewayError> {
        let at = ["users", user, "tokens", id];
        self.client
            .delete(&at)
            .await
            .map_err(|e| error(&at.join("/"), e))
    }
}
