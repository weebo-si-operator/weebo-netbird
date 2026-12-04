//! Builds the per-instance `RoutingSecretStore` (the kit's) from a
//! `NetbirdInstance`'s `secretStore`, and reads back what a target holds
//! (`SecretValues`, D27). Vault logins are cached per instance by the
//! kit's `VaultLogins`, and only attempted when a target routes to Vault.
//! A `NetbirdLocalInstance` writes Kubernetes `Secret`s only: the
//! operator's Vault identity is shared by every namespace.

use std::collections::BTreeMap;
use std::sync::Arc;

use api::Instance;
use api::common::{SecretStoreBackend, SecretTarget, VaultSecretStoreSpec};
use application::ports::{
    BoundInstance, SecretOwner, SecretStore, SecretStoreError, SecretStoreFactory, SecretValues,
};
use futures::FutureExt;
use k8s_openapi::api::core::v1::Secret;
use kube::{Api, Client, ResourceExt};
use weebo_kit_adapters::{
    K8sSecretStore, Resolved, RoutingSecretStore, VaultConfig, VaultLogins, VaultSecretStore,
    read_secret_key,
};

use crate::gateway_factory::OperatorInstances;

/// Server-side-apply manager of the `Secret`s this operator emits.
pub const FIELD_MANAGER: &str = "weebo-netbird-operator";
/// `app.kubernetes.io/managed-by` of the `Secret`s this operator emits.
pub const MANAGED_BY: &str = "weebo-netbird";
const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";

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

    /// A Kubernetes `Secret`'s data, when this operator wrote it for `owner`.
    async fn read_kubernetes(
        &self,
        namespace: &str,
        name: &str,
        owner: &SecretOwner<'_>,
    ) -> Result<Option<BTreeMap<String, String>>, SecretStoreError> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
        let Some(secret) = api
            .get_opt(name)
            .await
            .map_err(|e| SecretStoreError(format!("reading Secret {namespace}/{name}: {e}")))?
        else {
            return Ok(None);
        };
        let ours = secret.labels().get(MANAGED_BY_LABEL).map(String::as_str) == Some(MANAGED_BY)
            && secret
                .annotations()
                .get(api::SECRET_OWNER_ANNOTATION)
                .is_none_or(|o| owner.is(o));
        if !ours {
            return Ok(None);
        }
        Ok(Some(
            secret
                .data
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(k, v)| String::from_utf8(v.0).ok().map(|v| (k, v)))
                .collect(),
        ))
    }
}

/// Logs in to the Vault of `instance` (cached by `logins`).
async fn vault_for(
    client: Client,
    logins: Arc<VaultLogins>,
    instance: String,
    spec: VaultSecretStoreSpec,
) -> Result<Arc<VaultSecretStore>, String> {
    let ca = match &spec.ca_secret_ref {
        Some(r) => Some(read_secret_key(&client, r).await?.ok_or_else(|| {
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

#[async_trait::async_trait]
impl SecretValues for NetbirdSecretStoreFactory {
    async fn read(
        &self,
        bound: &BoundInstance,
        target: &SecretTarget,
        owner: &SecretOwner<'_>,
    ) -> Result<Option<BTreeMap<String, String>>, SecretStoreError> {
        let namespace = target
            .namespace
            .as_deref()
            .or(owner.namespace)
            .unwrap_or_default();
        if target.backend == SecretStoreBackend::Kubernetes {
            return self.read_kubernetes(namespace, &target.name, owner).await;
        }
        let vault = self
            .cluster_instance(bound)
            .await?
            .and_then(|i| {
                i.spec
                    .secret_store
                    .vault
                    .map(|v| (i.metadata.name.unwrap_or_default(), v))
            })
            .ok_or_else(|| SecretStoreError(format!("{bound} has no Vault secret store")))?;
        let store = vault_for(self.client.clone(), self.vault.clone(), vault.0, vault.1)
            .await
            .map_err(SecretStoreError)?;
        let path = match &target.path {
            Some(p) => p.trim_matches('/').to_string(),
            None => store.default_path(namespace, &target.name),
        };
        // shortcut: reads the instance's own mount only; a target on an
        // additional mount reads as absent (none is configured in v0.1).
        if target.mount.is_some() {
            return Ok(None);
        }
        match store.owner_of(&path).await? {
            Some(o) if owner.is(&o) => store.read_path(&path).await,
            _ => Ok(None),
        }
    }
}
