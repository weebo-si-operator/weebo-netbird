//! The objects of the API, typed on the fields the operator reads or owns.
//! Each object read back keeps its other fields in `rest`, sent again on a
//! `PUT`: NetBird replaces the whole object, a field left out is reset
//! (verified on 0.84.1 for groups, routes and the account settings, see
//! `docs/spike.md`). Fields NetBird only computes (`peers_count`…) travel
//! in `rest` too: the server ignores them on a write.
//!
//! References to other objects are [`Ids`]: NetBird answers some as
//! objects (`sources: [{id, name, …}]`) and wants them back as ids.

use std::collections::BTreeMap;

use serde::de::Deserializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The untyped fields of an object, kept for the next `PUT`.
pub type Rest = Map<String, Value>;

/// A list of object ids. Read from `null`, `["id"]` or `[{"id": …}]`;
/// written as `["id"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Ids(pub Vec<String>);

impl<'de> Deserialize<'de> for Ids {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Item {
            Id(String),
            Object { id: String },
        }
        let items = Option::<Vec<Item>>::deserialize(deserializer)?.unwrap_or_default();
        Ok(Ids(items
            .into_iter()
            .map(|i| match i {
                Item::Id(id) | Item::Object { id } => id,
            })
            .collect()))
    }
}

impl From<Vec<String>> for Ids {
    fn from(ids: Vec<String>) -> Self {
        Ids(ids)
    }
}

/// `null` read as the empty list.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// `GET /api/instance`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstanceStatus {
    pub setup_required: bool,
}

/// `POST /api/setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupRequest {
    pub email: String,
    pub password: String,
    pub name: String,
    /// Returns a PAT of the owner, only when the server runs with
    /// `NB_SETUP_PAT_ENABLED=true`.
    pub create_pat: bool,
    /// Days, 1 to 365.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pat_expire_in: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SetupResponse {
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub personal_access_token: Option<String>,
}

/// `GET /api/instance/version`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InstanceVersion {
    pub management_current_version: String,
    #[serde(default)]
    pub dashboard_available_version: Option<String>,
}

/// A network resource of a group or a policy rule: `{id, type}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// `/api/groups`. `peers` and `resources` are not the operator's (setup
/// keys, network resources and JWT propagation fill them) but a `PUT`
/// replaces them: they are sent back as read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Group {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    /// `api`, `integration` or `jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<String>,
    #[serde(default)]
    pub peers: Ids,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub resources: Vec<Resource>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/setup-keys`, as read. `key` is the full value only in the answer
/// of the creation, then its first 5 characters followed by `****`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SetupKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    /// `reusable` or `one-off`.
    #[serde(rename = "type")]
    pub key_type: String,
    /// RFC 3339; `0001-01-01T00:00:00Z` for a key that never expires.
    #[serde(default)]
    pub expires: String,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub auto_groups: Ids,
    #[serde(default)]
    pub usage_limit: u64,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub allow_extra_dns_labels: bool,
    #[serde(default)]
    pub key: String,
    /// `valid`, `revoked`, `expired` or `overused` (read only).
    #[serde(default)]
    pub state: String,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `POST /api/setup-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupKeyCreate {
    pub name: String,
    #[serde(rename = "type")]
    pub key_type: String,
    /// Seconds; `0`: never expires.
    pub expires_in: u64,
    pub auto_groups: Vec<String>,
    /// `0`: unlimited.
    pub usage_limit: u64,
    pub ephemeral: bool,
    pub allow_extra_dns_labels: bool,
}

/// `PUT /api/setup-keys/{id}`: the only two fields NetBird updates. A
/// revoked key can't be un-revoked (`422`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupKeyUpdate {
    pub revoked: bool,
    pub auto_groups: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

/// A rule of a policy, embedded in it (no endpoint of its own).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    /// `accept` or `drop`.
    pub action: String,
    pub bidirectional: bool,
    /// `all`, `tcp`, `udp`, `icmp` or `netbird-ssh`.
    pub protocol: String,
    #[serde(
        default,
        deserialize_with = "null_as_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ports: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub port_ranges: Vec<PortRange>,
    /// Skipped when empty: NetBird refuses `[]` next to a resource
    /// ("specify either destinations or destination resources").
    #[serde(default, skip_serializing_if = "Ids::is_empty")]
    pub sources: Ids,
    #[serde(default, skip_serializing_if = "Ids::is_empty")]
    pub destinations: Ids,
    #[serde(
        rename = "sourceResource",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_resource: Option<Resource>,
    #[serde(
        rename = "destinationResource",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub destination_resource: Option<Resource>,
    /// `netbird-ssh`: group id → local users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_groups: Option<BTreeMap<String, Vec<String>>>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/policies`. `PUT` replaces `rules` whole.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    #[serde(default)]
    pub source_posture_checks: Ids,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub rules: Vec<PolicyRule>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/routes`. `network` and `domains` are exclusive: a domain route
/// reads back with a placeholder `network` (`192.0.2.0/32`) that must not
/// be sent again ([`Route::for_write`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Route {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub description: String,
    /// NetBird's HA identifier, 1 to 40 characters.
    pub network_id: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer: String,
    #[serde(default, skip_serializing_if = "Ids::is_empty")]
    pub peer_groups: Ids,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(
        default,
        deserialize_with = "null_as_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domains: Vec<String>,
    pub metric: u16,
    pub masquerade: bool,
    #[serde(default)]
    pub groups: Ids,
    #[serde(default)]
    pub keep_route: bool,
    #[serde(default)]
    pub access_control_groups: Ids,
    #[serde(default)]
    pub skip_auto_apply: bool,
    #[serde(flatten)]
    pub rest: Rest,
}

impl Route {
    /// The body of a write: a domain route without its placeholder
    /// `network` (NetBird refuses both at once, `422`).
    pub fn for_write(mut self) -> Self {
        if !self.domains.is_empty() {
            self.network.clear();
        }
        self
    }
}

impl Ids {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nameserver {
    pub ip: String,
    /// `udp`.
    pub ns_type: String,
    pub port: u16,
}

/// `/api/dns/nameservers`. The name is unique, case-insensitive, at
/// creation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NameserverGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub nameservers: Vec<Nameserver>,
    pub enabled: bool,
    #[serde(default)]
    pub groups: Ids,
    pub primary: bool,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub domains: Vec<String>,
    #[serde(default)]
    pub search_domains_enabled: bool,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/networks`. Deleting one deletes its resources and routers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Network {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/networks/{id}/resources`. `groups` read as objects.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkResource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub address: String,
    pub enabled: bool,
    #[serde(default)]
    pub groups: Ids,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/networks/{id}/routers`: `peer` or `peer_groups`, not both.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkRouter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer: String,
    #[serde(default, skip_serializing_if = "Ids::is_empty")]
    pub peer_groups: Ids,
    pub metric: u16,
    pub masquerade: bool,
    pub enabled: bool,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/identity-providers`. `client_secret` is write-only: never read
/// back.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IdentityProvider {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `oidc`, `zitadel`, `entra`, `google`, `okta`, `pocketid`,
    /// `microsoft`, `adfs`.
    #[serde(rename = "type")]
    pub idp_type: String,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// The settings of the account: what `NetbirdAccountSettings` owns, the
/// rest kept.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_range: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_login_expiration_enabled: Option<bool>,
    /// Seconds, one hour at least.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_login_expiration: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_inactivity_expiration_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_inactivity_expiration: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_groups_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_groups_claim_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_allow_groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_propagation_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lazy_connection_enabled: Option<bool>,
    /// `disabled`, `latest` or a version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regular_users_view_blocked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_peer_dns_resolution_enabled: Option<bool>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `GET /api/accounts` (one element on a self-hosted server), `PUT
/// /api/accounts/{id}` with `{settings, onboarding}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub settings: AccountSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding: Option<Value>,
    #[serde(flatten)]
    pub rest: Rest,
}

/// The body of `PUT /api/accounts/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AccountUpdate {
    pub settings: AccountSettings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onboarding: Option<Value>,
}

/// `/api/dns/settings`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsSettings {
    #[serde(default)]
    pub disabled_management_groups: Ids,
    #[serde(flatten)]
    pub rest: Rest,
}

/// `/api/peers`: only what a reference by name needs.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Peer {
    pub id: String,
    pub name: String,
}

/// `/api/users`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct User {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_service_user: bool,
}

/// `POST /api/users` for a service user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceUserCreate {
    pub name: String,
    pub role: String,
    pub is_service_user: bool,
    pub auto_groups: Vec<String>,
}

/// A personal access token, as listed (`/api/users/{id}/tokens`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Token {
    pub id: String,
    pub name: String,
    /// RFC 3339.
    pub expiration_date: String,
    /// RFC 3339, absent until first used. The token a request is made
    /// with is stamped by that request.
    #[serde(default)]
    pub last_used: Option<String>,
}

/// `POST /api/users/{id}/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenCreate {
    pub name: String,
    /// Days, 1 to 365.
    pub expires_in: u32,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TokenCreated {
    pub personal_access_token: Token,
    pub plain_token: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn ids_read_as_ids_or_objects_or_null() {
        let ids: Ids = serde_json::from_value(json!([{"id": "a", "name": "x"}, "b"])).unwrap();
        assert_eq!(ids, Ids(vec!["a".into(), "b".into()]));
        let none: Ids = serde_json::from_value(json!(null)).unwrap();
        assert!(none.is_empty());
        assert_eq!(serde_json::to_value(&ids).unwrap(), json!(["a", "b"]));
    }

    #[test]
    fn a_group_round_trips_its_members_as_ids() {
        let read = json!({
            "id": "g1", "issued": "api", "name": "rift-s3", "peers_count": 1,
            "peers": [{"id": "p1", "name": "host"}],
            "resources": [{"id": "r1", "type": "domain"}], "resources_count": 1,
        });
        let group: Group = serde_json::from_value(read).unwrap();
        assert_eq!(group.peers, Ids(vec!["p1".into()]));
        let sent = serde_json::to_value(&group).unwrap();
        assert_eq!(sent["peers"], json!(["p1"]));
        assert_eq!(sent["resources"], json!([{"id": "r1", "type": "domain"}]));
        // Computed fields travel in `rest`: NetBird ignores them on a PUT.
        assert_eq!(sent["peers_count"], json!(1));
        let empty: Group = serde_json::from_value(
            json!({"id": "g", "name": "n", "peers": null, "resources": null}),
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&empty).unwrap()["peers"], json!([]));
    }

    #[test]
    fn a_policy_rule_sends_its_groups_back_as_ids() {
        let policy: Policy = serde_json::from_value(json!({
            "id": "p", "name": "Rift CI to S3", "description": "", "enabled": true,
            "source_posture_checks": null,
            "rules": [{
                "id": "p", "name": "r", "description": "", "enabled": true, "action": "accept",
                "bidirectional": false, "protocol": "tcp", "ports": ["9000"],
                "sources": [{"id": "g1", "name": "rift-ci", "peers_count": 0, "resources_count": 0}],
                "destinations": [{"id": "g2", "name": "rift-s3", "peers_count": 0, "resources_count": 1}],
            }],
        }))
        .unwrap();
        let rule = &serde_json::to_value(&policy).unwrap()["rules"][0];
        assert_eq!(rule["sources"], json!(["g1"]));
        assert_eq!(rule["destinations"], json!(["g2"]));
        assert_eq!(rule.get("port_ranges"), None);
    }

    #[test]
    fn a_domain_route_is_written_without_its_placeholder_network() {
        let route: Route = serde_json::from_value(json!({
            "id": "r", "description": "d", "network_id": "d", "enabled": true, "peer": "",
            "peer_groups": ["g"], "network": "192.0.2.0/32", "network_type": "Domain",
            "domains": ["a.example"], "metric": 9999, "masquerade": true, "groups": ["g2"],
            "keep_route": true, "access_control_groups": null, "skip_auto_apply": true,
        }))
        .unwrap();
        let sent = serde_json::to_value(route.for_write()).unwrap();
        assert_eq!(sent.get("network"), None);
        assert_eq!(sent.get("peer"), None);
        assert_eq!(sent["skip_auto_apply"], json!(true));
        assert_eq!(sent["domains"], json!(["a.example"]));
    }

    #[test]
    fn account_settings_keep_what_is_not_typed() {
        let account: Account = serde_json::from_value(json!({
            "id": "a", "domain": "netbird.selfhosted",
            "settings": {"network_range": "100.90.0.0/16", "peer_expose_enabled": false,
                         "extra": {"user_approval_required": true}},
            "onboarding": {"signup_form_pending": true},
        }))
        .unwrap();
        assert_eq!(
            account.settings.network_range.as_deref(),
            Some("100.90.0.0/16")
        );
        let sent = serde_json::to_value(AccountUpdate {
            settings: account.settings,
            onboarding: account.onboarding,
        })
        .unwrap();
        assert_eq!(
            sent["settings"]["extra"]["user_approval_required"],
            json!(true)
        );
        assert_eq!(sent["settings"]["peer_expose_enabled"], json!(false));
        assert_eq!(sent.get("domain"), None);
    }
}
