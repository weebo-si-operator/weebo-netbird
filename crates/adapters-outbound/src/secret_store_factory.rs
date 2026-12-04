//! Builds the per-instance `RoutingSecretStore` (the kit's) from a
//! `NetbirdInstance`'s `secretStore`. Vault logins are cached per instance by the
//! kit's `VaultLogins`, and only attempted when a target routes to Vault.
//! A `NetbirdLocalInstance` writes Kubernetes `Secret`s only: the
//! operator's Vault identity is shared by every namespace.

use std::sync::Arc;

use api::Instance;
use api::common::{SecretStoreBackend, VaultSecretStoreSpec};
use application::ports::{BoundInstance, SecretStore, SecretStoreError, SecretStoreFactory};
use futures::FutureExt;
use kube::{Client, ResourceExt};
use weebo_kit_adapters::{
    K8sSecretStore, Resolved, RoutingSecretStore, VaultConfig, VaultLogins, VaultSecretStore,
    read_secret_key,
};

use crate::gateway_factory::OperatorInstances;

/// Server-side-apply manager of the `Secret`s this operator emits.
pub const FIELD_MANAGER: &str = "weebo-netbird-operator";
/// `app.kubernetes.io/managed-by` of the `Secret`s this operator emits.
pub const MANAGED_BY: &str = "weebo-netbird";

/// The Kubernetes secret store, labelled and annotated as this operator's.
pub fn kubernetes_secret_store(client: Client) -> K8sSecretStore {
    K8sSecretStore::new(
        client,
        FIELD_MANAGER,
        MANAGED_BY,
        api::SECRET_OWNER_ANNOTATION,
    )
}

pub struct NetbirdSecretStoreFactory {
    client: Client,
    instances: Arc<OperatorInstances>,
    kubernetes: Arc<K8sSecretStore>,
    vault: Arc<VaultLogins>,
}

impl NetbirdSecretStoreFactory {
    pub fn new(client: Client, instances: Arc<OperatorInstances>) -> Self {
        Self {
            instances,
            kubernetes: Arc::new(kubernetes_secret_store(client.clone())),
            client,
            vault: Arc::new(VaultLogins::default()),
        }
    }

    async fn cluster_instance(
        &self,
        bound: &BoundInstance,
    ) -> Result<Option<Instance>, SecretStoreError> {
        match self
            .instances
            .get(bound)
            .await
            .map_err(|e| SecretStoreError(e.to_string()))?
            .ok_or_else(|| SecretStoreError(format!("{bound} not found")))?
        {
            Resolved::Cluster(instance) => Ok(Some(instance)),
            Resolved::Local(_) => Ok(None),
        }
    }
}

/// The kit's Vault connection of an instance's `secretStore.vault`, and
/// the CA bundle its `caSecretRef` names (read here).
pub async fn vault_config(
    client: &Client,
    spec: &VaultSecretStoreSpec,
) -> Result<(VaultConfig, Option<Vec<u8>>), String> {
    let ca = match &spec.ca_secret_ref {
        Some(r) => Some(read_secret_key(client, r).await?.ok_or_else(|| {
            format!(
                "Vault caSecretRef {}/{} has no key {:?}",
                r.namespace, r.name, r.key
            )
        })?),
        None => None,
    };
    let config = VaultConfig {
        address: spec.address.clone(),
        mount: spec.mount.clone(),
        path_prefix: spec.path_prefix.clone(),
        path_grants: spec.path_grants.clone(),
        additional_mounts: Vec::new(),
        kubernetes_auth_role: spec.kubernetes_auth_role.clone(),
        kubernetes_auth_mount: spec.kubernetes_auth_mount.clone(),
        ca_source: spec
            .ca_secret_ref
            .as_ref()
            .zip(ca.as_ref())
            .map(|(r, pem)| VaultConfig::ca_source_of(r, pem)),
    };
    Ok((config, ca))
}

/// Logs in to the Vault of `instance` (cached by `logins`).
async fn vault_for(
    client: Client,
    logins: Arc<VaultLogins>,
    instance: String,
    spec: VaultSecretStoreSpec,
) -> Result<Arc<VaultSecretStore>, String> {
    let (config, ca) = vault_config(&client, &spec).await?;
    logins
        .get(&instance, &config, || async move { Ok(ca) })
        .await
        .map_err(|e| e.to_string())
}

#[async_trait::async_trait]
impl SecretStoreFactory for NetbirdSecretStoreFactory {
    async fn store_for(
        &self,
        bound: &BoundInstance,
    ) -> Result<Arc<dyn SecretStore>, SecretStoreError> {
        let Some(instance) = self.cluster_instance(bound).await? else {
            return Ok(Arc::new(RoutingSecretStore::new(
                self.kubernetes.clone(),
                Err(format!(
                    "{bound} writes Kubernetes Secrets only: Vault targets need a NetbirdInstance"
                )),
                SecretStoreBackend::Kubernetes,
            )));
        };
        let store_spec = &instance.spec.secret_store;
        // A broken Vault must not block Kubernetes targets: it is only
        // logged in to when a target routes to it.
        let Some(vault) = store_spec.vault.clone() else {
            return Ok(Arc::new(RoutingSecretStore::new(
                self.kubernetes.clone(),
                Err(format!(
                    "NetbirdInstance {:?} has no secretStore.vault configured",
                    instance.name_any()
                )),
                store_spec.backend,
            )));
        };
        let (client, logins, name) = (self.client.clone(), self.vault.clone(), instance.name_any());
        Ok(Arc::new(RoutingSecretStore::lazy(
            self.kubernetes.clone(),
            Box::new(move || vault_for(client, logins, name, vault).boxed()),
            store_spec.backend,
        )))
    }
}
