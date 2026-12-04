//! The status every CRD of this operator shares.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use weebo_kit_api::{BoundInstance, Condition};

/// What the operator observed and recorded for the object.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// The `metadata.generation` the last successful reconcile applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Identifier of the remote object, as NetBird returned it. Its
    /// presence means this CR created (or was imported onto) that object:
    /// it is read by this id, never looked up by name, and the finalizer
    /// only deletes what is recorded here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    /// The instance this object was resolved to and stays bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<BoundInstance>,
    /// The `rotate-secret` nonce the emitted secret was last rotated for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rotation: Option<String>,
    /// A setup key: the `expiresIn` it was created with (NetBird keeps
    /// only the expiry date).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_expires_in: Option<u64>,
    /// A setup key: the keys a rotation replaced but has not deleted yet
    /// (a target write or the delete failed). The next reconcile writes
    /// the current key to every target, then deletes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_key_ids: Vec<String>,
    /// A setup key: every target its value may have been written to,
    /// recorded before the write. A target dropped from
    /// `spec.secretTargets` has the value deleted there; the finalizer
    /// deletes it from all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_targets: Vec<crate::common::SecretTarget>,
    /// A network: the ids of its resources, by resource name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<NamedId>,
    /// A network: the ids of its routers, by router name (`router-<index>`
    /// when unnamed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routers: Vec<NamedId>,
    /// A route or a network: the NetBird peer each single `peer`
    /// reference resolved to, by peer name. A name that later resolves to
    /// another peer fails `PeerChanged` unless the CR carries
    /// `allow-disruptive-update`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<NamedId>,
    /// An identity provider: SHA-256 of the client secret last sent
    /// (NetBird never returns it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_hash: Option<String>,
    /// An instance: the NetBird version it answered with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// An instance: the operator's token in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<TokenStatus>,
    /// `Ready`, carrying one of the operator's reason codes.
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// A NetBird id, by the name the CR gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NamedId {
    /// The name the CR gives it.
    pub name: String,
    /// The remote object's id.
    pub id: String,
}

/// The token an instance's operator authenticates with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenStatus {
    /// Its NetBird id.
    pub id: String,
    /// RFC 3339.
    pub expires_at: String,
}
