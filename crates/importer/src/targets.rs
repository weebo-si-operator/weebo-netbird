//! A setup key's secret targets before the import (D14): what each holds
//! and who owns it, then taken over without the value being rewritten. A
//! Kubernetes `Secret` gets the marks the kit's store recognises (the
//! `managed-by` label, the owner annotation); a Vault path records the CR
//! as owner of the one adopted key (`owner-keys`), so the other keys there
//! (Terraform's) survive the kit's later merges.

use std::collections::BTreeSet;

use adapters_outbound::secret_store_factory::MANAGED_BY;
use api::common::{SecretStoreBackend, SecretTarget};
use application::ports::SecretOwner;
use application::use_cases::import::{Held, Look};
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Patch, PatchParams};
use kube::{Api, Client, ResourceExt};
use serde_json::json;
use weebo_kit_adapters::{MANAGED_BY_LABEL, PathMetadata, VaultSecretStore};
use weebo_kit_domain::vault_paths::Writer;

/// Reads and claims targets: Kubernetes through `client`, Vault through
/// the instance's store (`None`: the instance has none).
pub struct Targets<'a> {
    pub client: &'a Client,
    pub vault: Option<&'a VaultSecretStore>,
}

fn namespace<'t>(target: &'t SecretTarget, owner: &SecretOwner<'t>) -> Result<&'t str, String> {
    target
        .namespace
        .as_deref()
        .or(owner.namespace)
        .ok_or_else(|| format!("secret target {:?} names no namespace", target.name))
}

impl Targets<'_> {
    /// What `target` holds under `key`, and for whom.
    pub async fn look(
        &self,
        target: &SecretTarget,
        key: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<Held, String> {
        weebo_kit_application::emit::check_target(target, owner).map_err(|e| e.to_string())?;
        match target.backend {
            SecretStoreBackend::Kubernetes => self.look_kubernetes(target, key, owner).await,
            SecretStoreBackend::Vault => self.look_vault(target, key, owner).await,
        }
    }

    /// Records `owner` on a target found free by `looked`, its value
    /// untouched. A target that changed since (another owner, another
    /// value: one the plan never checked) is refused.
    pub async fn claim(&self, looked: &Look, owner: &SecretOwner<'_>) -> Result<(), String> {
        let (target, key) = (&looked.target, looked.key.as_str());
        let (held, version) = match target.backend {
            SecretStoreBackend::Kubernetes => self.read_kubernetes(target, key, owner).await?,
            SecretStoreBackend::Vault => (self.look_vault(target, key, owner).await?, None),
        };
        // Never the values in the message: they are setup keys.
        if held != looked.held {
            return Err(format!(
                "secret target {:?} changed since the plan: run the import again",
                target.name
            ));
        }
        match target.backend {
            SecretStoreBackend::Kubernetes => self.claim_kubernetes(target, owner, version).await,
            SecretStoreBackend::Vault => self.claim_vault(target, key, owner).await,
        }
    }

    async fn look_kubernetes(
        &self,
        target: &SecretTarget,
        key: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<Held, String> {
        Ok(self.read_kubernetes(target, key, owner).await?.0)
    }

    /// What the Secret holds, and its resourceVersion (`None`: absent).
    async fn read_kubernetes(
        &self,
        target: &SecretTarget,
        key: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<(Held, Option<String>), String> {
        let ns = namespace(target, owner)?;
        let api: Api<Secret> = Api::namespaced(self.client.clone(), ns);
        let Some(secret) = api
            .get_opt(&target.name)
            .await
            .map_err(|e| format!("reading Secret {ns}/{}: {e}", target.name))?
        else {
            return Ok((Held::Free(None), None));
        };
        let value = secret
            .data
            .as_ref()
            .and_then(|d| d.get(key))
            .map(|v| String::from_utf8(v.0.clone()))
            .transpose()
            .map_err(|_| format!("Secret {ns}/{} key {key:?} is not UTF-8", target.name))?;
        let label = secret.labels().get(MANAGED_BY_LABEL).map(String::as_str);
        let recorded = secret.annotations().get(api::SECRET_OWNER_ANNOTATION);
        // The kit's own rules (`K8sSecretStore`): label + this owner, or
        // the label alone, is ours; anything else marked is someone else's.
        let held = match (label, recorded) {
            (Some(MANAGED_BY), Some(id)) if owner.is(id) => Held::Ours(value),
            (Some(MANAGED_BY), None) => Held::Ours(value),
            // A claim cut halfway (annotation, no label): claimed again.
            (None, Some(id)) if owner.is(id) => Held::Free(value),
            (_, Some(id)) => Held::Foreign(id.clone()),
            (Some(by), None) => Held::Foreign(format!("managed by {by}")),
            (None, None) => Held::Free(value),
        };
        Ok((held, secret.resource_version()))
    }

    async fn claim_kubernetes(
        &self,
        target: &SecretTarget,
        owner: &SecretOwner<'_>,
        version: Option<String>,
    ) -> Result<(), String> {
        let ns = namespace(target, owner)?;
        let api: Api<Secret> = Api::namespaced(self.client.clone(), ns);
        let what = format!("Secret {ns}/{}", target.name);
        // Absent: the operator creates it (a --rotate import).
        let Some(version) = version else {
            return Ok(());
        };
        // Guarded by the resourceVersion of the read checked against the
        // plan: a Secret changed since is not claimed.
        let patch = json!({
            "metadata": {
                "resourceVersion": version,
                "labels": { MANAGED_BY_LABEL: MANAGED_BY },
                "annotations": { api::SECRET_OWNER_ANNOTATION: owner.id() },
            }
        });
        api.patch(&target.name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map(|_| ())
            .map_err(|e| format!("claiming {what}: {e}"))
    }

    fn vault(&self) -> Result<&VaultSecretStore, String> {
        self.vault
            .ok_or_else(|| "a Vault target, but the instance has no secretStore.vault".to_string())
    }

    /// The target's path on the instance's mount (the kit's routing rules;
    /// an additional mount is not imported).
    fn vault_path(&self, target: &SecretTarget, owner: &SecretOwner<'_>) -> Result<String, String> {
        let vault = self.vault()?;
        if target.mount.as_deref().is_some_and(|m| m != vault.mount()) {
            return Err(format!(
                "secret target {:?}: the importer takes over paths of the instance's own mount only",
                target.name
            ));
        }
        let ns = target.namespace.as_deref().or(owner.namespace);
        let writer = match owner.namespace {
            Some(ns) => Writer::Namespaced(ns),
            None => Writer::Cluster,
        };
        match target.path.as_deref() {
            Some(path) => vault
                .check_path(writer, ns, path)
                .map(str::to_string)
                .map_err(|e| format!("secret target {:?}: {e}", target.name)),
            None => Ok(vault.default_path(ns.unwrap_or_default(), &target.name)),
        }
    }

    async fn look_vault(
        &self,
        target: &SecretTarget,
        key: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<Held, String> {
        let vault = self.vault()?;
        let path = self.vault_path(target, owner)?;
        let value = || async {
            Ok::<_, String>(
                vault
                    .read_path(&path)
                    .await
                    .map_err(|e| e.to_string())?
                    .and_then(|mut data| data.remove(key)),
            )
        };
        match vault.metadata(&path).await.map_err(|e| e.to_string())? {
            PathMetadata::Unreadable => Err(format!(
                "Vault path {path}: its metadata can't be read, so neither can its owner"
            )),
            PathMetadata::Present {
                owner: Some(other), ..
            } if !owner.is(&other) => Ok(Held::Foreign(other)),
            PathMetadata::Present { owner: Some(_), .. } => Ok(Held::Ours(value().await?)),
            PathMetadata::Present { owner: None, .. } | PathMetadata::Absent => {
                Ok(Held::Free(value().await?))
            }
        }
    }

    async fn claim_vault(
        &self,
        target: &SecretTarget,
        key: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<(), String> {
        let vault = self.vault()?;
        let path = self.vault_path(target, owner)?;
        let id = owner.id();
        let keys = BTreeSet::from([key.to_string()]);
        vault
            .set_owner(&path, Some((&id, &keys)))
            .await
            .map_err(|e| e.to_string())?;
        // Read back: of two concurrent claims, the one read back wins.
        match vault.owner_of(&path).await.map_err(|e| e.to_string())? {
            Some(recorded) if recorded == id => Ok(()),
            other => Err(format!(
                "Vault path {path}: owner read back is {other:?}, not {id}"
            )),
        }
    }
}
