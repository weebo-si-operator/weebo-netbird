use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{DeletionPolicy, InstanceRef, SecretKeyRef};
use crate::status::Status;

/// An identity provider of NetBird's embedded IdP (the users of the
/// dashboard and of the clients log in through it). Its client secret is
/// never read back: a hash in the status tells when the Secret changed.
#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[kube(
    group = "netbird.weebo.io",
    version = "v1alpha1",
    kind = "NetbirdIdentityProvider",
    plural = "netbirdidentityproviders",
    status = "Status",
    printcolumn = r#"{"name":"Type","type":"string","jsonPath":".spec.type"}"#,
    printcolumn = r#"{"name":"Instance","type":"string","jsonPath":".status.instance.name"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct NetbirdIdentityProviderSpec {
    /// The instance the provider lives on. Unset: the only
    /// `NetbirdInstance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_ref: Option<InstanceRef>,
    /// The provider's flavour: `oidc` for any OpenID Connect issuer, or
    /// one the remote server knows by name.
    #[serde(rename = "type")]
    pub idp_type: IdpType,
    /// The name the login page shows. Default: `metadata.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The OIDC issuer, `https://` (NetBird fetches its discovery
    /// document at creation).
    #[schemars(regex(pattern = r"^https://"))]
    pub issuer: String,
    /// The OAuth2 client id, in a `Secret`.
    pub client_id_secret_ref: SecretKeyRef,
    /// The OAuth2 client secret, in a `Secret`. Read on every reconcile: a
    /// changed value is sent again.
    pub client_secret_ref: SecretKeyRef,
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IdpType {
    Oidc,
    Zitadel,
    Entra,
    Google,
    Okta,
    Pocketid,
    Microsoft,
    Adfs,
}

impl IdpType {
    pub const fn wire(self) -> &'static str {
        match self {
            IdpType::Oidc => "oidc",
            IdpType::Zitadel => "zitadel",
            IdpType::Entra => "entra",
            IdpType::Google => "google",
            IdpType::Okta => "okta",
            IdpType::Pocketid => "pocketid",
            IdpType::Microsoft => "microsoft",
            IdpType::Adfs => "adfs",
        }
    }
}

impl NetbirdIdentityProvider {
    pub fn remote_name(&self) -> String {
        self.spec
            .display_name
            .clone()
            .unwrap_or_else(|| self.name_any())
    }
}
