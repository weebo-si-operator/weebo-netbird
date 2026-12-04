use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, GroupRef, InstanceRef, SecretTarget};
use crate::status::Status;

/// A NetBird setup key, its value published to `secretTargets` (NetBird
/// shows it once, at creation). Only `autoGroups` and `revoked` are
/// updated in place; any other change issues a new key, rewrites the
/// targets and deletes the old key — with
/// `netbird.weebo.io/allow-disruptive-update: "true"` only. A
/// `netbird.weebo.io/rotate-secret` nonce, or a target that lost the
/// value, issues a new key too.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdSetupKey",
    plural = "netbirdsetupkeys",
    namespaced,
    status = "Status",
    printcolumn = r#"{"name":"Type","type":"string","jsonPath":".spec.type"}"#,
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdSetupKeySpec {
    /// The instance the key lives on. Unset: the only `NetbirdInstance`,
    /// else the only `NetbirdLocalInstance` of this namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The key's name in NetBird. Default: `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `Reusable` (default): any number of peers, up to `usageLimit`;
    /// `OneOff`: a single peer.
    #[serde(rename = "type", default)]
    pub key_type: SetupKeyType,
    /// Seconds until the key expires; `0` (default): never. A reusable key
    /// that never expires and isn't ephemeral is a permanent entry into
    /// its groups (the webhook warns).
    #[serde(default)]
    pub expires_in: u64,
    /// How many peers may register with a reusable key; `0`: unlimited.
    #[serde(default)]
    pub usage_limit: u64,
    /// Peers registered with the key are removed once offline.
    #[serde(default)]
    pub ephemeral: bool,
    /// Peers may register extra DNS labels.
    #[serde(default)]
    pub allow_extra_dns_labels: bool,
    /// The groups peers registering with the key join.
    #[serde(default)]
    pub auto_groups: Vec<GroupRef>,
    /// Revokes the key (peers already registered stay). Can't be undone in
    /// place: back to `false` issues a new key.
    #[serde(default)]
    pub revoked: bool,
    /// Where the key's value is written. Unset: a Kubernetes `Secret` (or
    /// the instance's default backend) named after the CR.
    #[serde(default)]
    pub secret_targets: Vec<SetupKeyTarget>,
    /// `Delete` (default) deletes the key from NetBird (peers registered
    /// with it stay) and its value from the targets.
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum SetupKeyType {
    #[default]
    Reusable,
    OneOff,
}

/// A secret target, and the key the value is written under.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SetupKeyTarget {
    #[serde(flatten)]
    pub target: SecretTarget,
    /// The key of the `Secret` / Vault secret holding the value.
    #[serde(default = "default_key")]
    pub key: String,
}

/// The key a target holds the value under by default, the variable the
/// NetBird client reads (`envFrom`).
pub const DEFAULT_KEY: &str = "NB_SETUP_KEY";

fn default_key() -> String {
    DEFAULT_KEY.to_string()
}

impl NetbirdSetupKey {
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
        let spec: NetbirdSetupKeySpec = serde_json::from_value(serde_json::json!({
            "type": "Reusable", "ephemeral": true, "expiresIn": 0,
            "autoGroups": [{"name": "rift-ci"}],
            "secretTargets": [{"backend": "vault", "name": "rift-ci", "path": "risym/vpn", "key": "NETBIRD_SETUP_KEY"}],
        }))
        .unwrap();
        assert_eq!(spec.secret_targets[0].key, "NETBIRD_SETUP_KEY");
        assert_eq!(
            spec.secret_targets[0].target.path.as_deref(),
            Some("risym/vpn")
        );
        let t: SetupKeyTarget = serde_json::from_value(serde_json::json!({"name": "k"})).unwrap();
        assert_eq!(t.key, DEFAULT_KEY);
    }
}
