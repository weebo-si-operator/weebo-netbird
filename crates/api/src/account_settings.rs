use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{GroupRef, InstanceRef};
use crate::status::Status;

/// The settings of the instance's NetBird account (one account per
/// self-hosted server). One per instance: a second one shows
/// `AccountSettingsConflict` and changes nothing. A field left unset is no
/// opinion: never written. Deleting the CR leaves the settings as they
/// are.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdAccountSettings",
    plural = "netbirdaccountsettings",
    status = "Status",
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdAccountSettingsSpec {
    /// The instance whose account this is. Unset: the only
    /// `NetbirdInstance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The IPv4 range peers get their address from, e.g. `100.64.0.0/16`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_range: Option<String>,
    /// The DNS domain of the peers, e.g. `netbird.internal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_domain: Option<String>,
    /// Peers added by an SSO login must log in again after `duration`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_login_expiration: Option<Expiration>,
    /// Peers inactive for `duration` must log in again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_inactivity_expiration: Option<Expiration>,
    /// Groups taken from a claim of the users' JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_groups: Option<JwtGroups>,
    /// A user's groups are propagated to the peers they add.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_propagation: Option<bool>,
    /// Peers connect lazily, on first traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lazy_connection: Option<bool>,
    /// The version clients update to: `disabled`, `latest` or a version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_version: Option<String>,
    /// Regular users see only their own peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regular_users_view_blocked: Option<bool>,
    /// Routing peers resolve DNS for the routed domains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_peer_dns_resolution: Option<bool>,
    /// The account's DNS settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsSettings>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Expiration {
    /// Turns the expiration on. `false`: peers never have to log in again
    /// for this reason.
    pub enabled: bool,
    /// Seconds (a login expiration of one hour at least).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub duration: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct JwtGroups {
    /// Read the users' groups from `claimName` of their JWT.
    pub enabled: bool,
    /// The JWT claim holding the groups, e.g. `groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_name: Option<String>,
    /// Only users in one of these groups may log in. Unset: no opinion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_groups: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DnsSettings {
    /// Groups whose peers don't get their DNS managed by NetBird. Set: the
    /// whole list is owned.
    pub disabled_management_groups: Vec<GroupRef>,
}
