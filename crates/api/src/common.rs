//! Field types shared across CRDs. Those every weebo operator shares
//! (secret refs and targets, CR refs, TLS) come from the kit.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use weebo_kit_api::{
    BoundInstance, InstanceKind, InstanceRef, LocalSecretKeyRef, LocalTlsOptions, ObjectRef,
    SecretKeyRef, SecretStoreBackend, SecretTarget, SharedWith, TlsOptions, VaultPathGrant,
};

/// What happens to the NetBird object when its CR is deleted.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, JsonSchema, PartialEq, Eq)]
pub enum DeletionPolicy {
    /// Delete the NetBird object (and the secrets the CR emitted).
    #[default]
    Delete,
    /// Leave the NetBird object in place, only drop the CR.
    Orphan,
}

/// A NetBird group: a `NetbirdGroup` of this operator (`name`), or a group
/// NetBird already has and nobody declares (`external`, its NetBird name:
/// the groups JWT propagation creates). An external group is read only,
/// resolved to its id on every reconcile.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "has(self.name) != has(self.external)",
    "message": "a group reference names a NetbirdGroup (name) or a NetBird group (external), exactly one"
}]))]
pub struct GroupRef {
    /// `metadata.name` of a `NetbirdGroup` (cluster-scoped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 253))]
    pub name: Option<String>,
    /// The name of a group in NetBird no `NetbirdGroup` declares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 253))]
    pub external: Option<String>,
}

/// A NetBird posture check, by its NetBird name (unique there), as made in
/// the dashboard or the API: resolved to its id on every reconcile.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PostureCheckRef {
    /// The name of a posture check in NetBird.
    #[schemars(length(min = 1, max = 253))]
    pub external: String,
}

impl GroupRef {
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            external: None,
        }
    }

    pub fn external(name: impl Into<String>) -> Self {
        Self {
            name: None,
            external: Some(name.into()),
        }
    }

    /// The name a `NetbirdNamespacePolicy`'s `groups` lists it under.
    pub fn policy_name(&self) -> &str {
        self.name
            .as_deref()
            .or(self.external.as_deref())
            .unwrap_or_default()
    }
}

/// Default destination of the secrets the instance's CRs emit. Not a Rust
/// sum type: kube-core's CRD schema generation can't merge an
/// internally-tagged enum whose variants carry different discriminator
/// schemas. "`vault` set iff `backend: vault`" is checked by the secret
/// store factory.
#[derive(Serialize, Deserialize, Clone, Debug, Default, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecretStoreSpec {
    /// Backend of a CR's implicit target (one named after the CR, when it
    /// lists no `secretTargets`).
    #[serde(default)]
    pub backend: SecretStoreBackend,
    /// The Vault connection a `vault` target writes through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultSecretStoreSpec>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "!has(self.pathGrants) || self.pathGrants.all(g, !has(g.clusterScoped) || !g.clusterScoped)",
     "message": "pathGrants name namespaces: every object writing secrets is namespaced, clusterScoped grants never apply"}
]))]
pub struct VaultSecretStoreSpec {
    /// Vault server address, e.g. `https://vault.example.com:8200`.
    // Drawn by the docs' CRD IDE (the kit's shared schematic kinds).
    #[schemars(extend("x-weebo-produces" = { "kind": { "group": "schematic.weebo.io", "kind": "VaultServer" }, "name": ["."] }))]
    pub address: String,
    /// KV v2 secrets engine mount (e.g. `secret`) secrets are written under.
    pub mount: String,
    /// Path prefix under `mount`: the default KV path of a target is
    /// `<pathPrefix>/<namespace>/<name>`. Empty: `<namespace>/<name>`. An
    /// explicit `path` must stay under `<pathPrefix>/<namespace>/` unless
    /// `pathGrants` opens it.
    ///
    /// With an empty prefix, a path holding a value no CR owns (written by
    /// another tool) is taken over by the first CR writing it: only the
    /// Vault policy of the operator's role then keeps a CR away from such
    /// values.
    #[serde(default = "default_vault_path_prefix")]
    pub path_prefix: String,
    /// Vault paths this instance's CRs may write to outside their
    /// namespace's subtree `<pathPrefix>/<namespace>/`, per namespace —
    /// the paths a migration takes over as they are (`reserved/…`). The
    /// Vault policy of the operator's role stays the hard bound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32))]
    pub path_grants: Vec<VaultPathGrant>,
    /// Vault Kubernetes-auth role the operator authenticates as.
    pub kubernetes_auth_role: String,
    /// Mount path of Vault's Kubernetes auth backend.
    #[serde(default = "default_kubernetes_auth_mount")]
    pub kubernetes_auth_mount: String,
    /// A private CA to verify Vault's TLS with: a PEM bundle under `key`
    /// of a `Secret`. Unset: the system trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_secret_ref: Option<SecretKeyRef>,
}

fn default_vault_path_prefix() -> String {
    "weebo-netbird".to_string()
}

fn default_kubernetes_auth_mount() -> String {
    "kubernetes".to_string()
}

/// D11: the operator renews its own token before it expires: it creates a
/// new one, writes it to the token Secret, reads it back, then deletes the
/// old one. It refuses (`TokenRotationRefused`, nothing created nor
/// deleted) when another controller manages that Secret — an owner
/// (ExternalSecret, SealedSecret…), an `app.kubernetes.io/managed-by`
/// other than `weebo-netbird` (Helm included), Argo CD
/// (`argocd.argoproj.io/instance`, `argocd.argoproj.io/tracking-id`) or Flux
/// tracking — since it would put the old value back once the old token is
/// gone; when the Secret didn't keep the new value; and when it can't tell
/// its own token among the service user's (give it a service user of its
/// own).
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "!has(self.renewBefore) || (duration(self.renewBefore) > duration('0s') && duration(self.renewBefore) <= duration('8736h'))",
    "message": "renewBefore must be above 0 and at most 8736h (364 days): tokens last 365 days"
}]))]
pub struct TokenRotation {
    /// Renew the token. Turn off when a third party writes the token
    /// Secret (the token then has to be renewed there).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// How long before its expiry the token is renewed, e.g. `720h`; at
    /// most `8736h` (a new token lasts 365 days).
    #[serde(default = "default_renew_before")]
    #[schemars(regex(pattern = r"^([0-9]+[hms])+$"))]
    pub renew_before: String,
    /// The NetBird service user the token belongs to. Its tokens are
    /// listed to find the one in use, and the new one is created on it.
    #[serde(default = "default_service_user")]
    #[schemars(length(min = 1))]
    pub service_user: String,
}

impl Default for TokenRotation {
    fn default() -> Self {
        Self {
            enabled: true,
            renew_before: default_renew_before(),
            service_user: default_service_user(),
        }
    }
}

fn default_renew_before() -> String {
    "720h".to_string()
}

fn default_service_user() -> String {
    "weebo-netbird-operator".to_string()
}

pub(crate) fn yes() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let v: VaultSecretStoreSpec = serde_json::from_value(serde_json::json!({
            "address": "https://vault:8200", "mount": "mv", "kubernetesAuthRole": "netbird-operator",
        }))
        .unwrap();
        assert_eq!(v.path_prefix, "weebo-netbird");
        let r: TokenRotation = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(r, TokenRotation::default());
        assert!(r.enabled);
        // The CEL bound is the reconcile's.
        let schema = serde_json::to_value(schemars::schema_for!(TokenRotation)).unwrap();
        let rule = schema["x-kubernetes-validations"][0]["rule"]
            .as_str()
            .unwrap();
        assert!(rule.contains(&format!(
            "'{}h'",
            domain::token::MAX_RENEW_BEFORE_SECS / 3600
        )));
    }

    #[test]
    fn a_group_ref_is_one_or_the_other() {
        let schema = serde_json::to_value(schemars::schema_for!(GroupRef)).unwrap();
        assert_eq!(
            schema["x-kubernetes-validations"][0]["rule"],
            "has(self.name) != has(self.external)"
        );
        assert_eq!(
            GroupRef::external("weebo_admin").policy_name(),
            "weebo_admin"
        );
    }
}
