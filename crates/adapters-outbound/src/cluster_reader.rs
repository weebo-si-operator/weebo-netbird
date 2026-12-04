//! [`KubeClusterReader`]: the [`ClusterReader`] and [`PolicySource`] ports
//! over the Kubernetes API.
//!
//! shortcut: reads the API on every call, not the binary's reflector
//! stores, and ignores `watch.labelSelector`; move to stores (as
//! weebo-stalwart's) when a cluster holds hundreds of these CRs.

use std::sync::Arc;

use api::common::{SecretKeyRef, SecretStoreBackend};
use api::namespace_policy::NamespaceRule;
use api::status::Status;
use api::{
    NetbirdAccountSettings, NetbirdGroup, NetbirdIdentityProvider, NetbirdNameserverGroup,
    NetbirdNamespacePolicy, NetbirdNetwork, NetbirdPolicy, NetbirdRoute, NetbirdSetupKey,
};
use application::ports::{
    BoundInstance, ClusterError, ClusterReader, InstanceSettings, PolicySource, RefState,
    VaultPaths,
};
use domain::model::{ResourceRef, resource_type};
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{ListParams, Patch, PatchParams};
use kube::{Api, Client, Resource, ResourceExt};
use weebo_kit_adapters::{Resolved, read_secret_key};
use weebo_kit_api::status::ready;

use crate::gateway_factory::OperatorInstances;
use crate::secret_store_factory::{FIELD_MANAGER, MANAGED_BY};

pub struct KubeClusterReader {
    client: Client,
    instances: Arc<OperatorInstances>,
}

impl KubeClusterReader {
    pub fn new(client: Client, instances: Arc<OperatorInstances>) -> Self {
        Self { client, instances }
    }
}

fn kube_error(e: impl std::fmt::Display) -> ClusterError {
    ClusterError(e.to_string())
}

fn is_ready(status: Option<&Status>) -> bool {
    status
        .and_then(|s| ready(&s.conditions))
        .is_some_and(|c| c.status == "True")
}

fn ref_state(status: Option<&Status>) -> RefState {
    RefState {
        remote_id: status.and_then(|s| s.remote_id.clone()),
        ready: is_ready(status),
        instance: status.and_then(|s| s.instance.clone()),
        resources: Default::default(),
    }
}

/// The CRs of `K` whose status records `remote_id` on `instance`.
async fn claimants_of<K>(
    client: &Client,
    remote_id: &str,
    instance: &BoundInstance,
    status: fn(&K) -> Option<&Status>,
) -> Result<Vec<String>, ClusterError>
where
    K: Resource<DynamicType = ()> + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
{
    let api: Api<K> = Api::all(client.clone());
    Ok(api
        .list(&ListParams::default())
        .await
        .map_err(kube_error)?
        .items
        .iter()
        .filter(|cr| {
            status(cr).is_some_and(|s| {
                s.remote_id.as_deref() == Some(remote_id)
                    && s.instance.as_ref().is_none_or(|i| i == instance)
            })
        })
        .map(|cr| match cr.namespace() {
            Some(ns) => format!("{}/{ns}/{}", K::kind(&()), cr.name_any()),
            None => format!("{}/{}", K::kind(&()), cr.name_any()),
        })
        .collect())
}

#[async_trait::async_trait]
impl ClusterReader for KubeClusterReader {
    async fn claimants(
        &self,
        kind: &str,
        remote_id: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let c = &self.client;
        let (id, on) = (remote_id, instance);
        match kind {
            "NetbirdGroup" => claimants_of::<NetbirdGroup>(c, id, on, |k| k.status.as_ref()).await,
            "NetbirdAccountSettings" => {
                claimants_of::<NetbirdAccountSettings>(c, id, on, |k| k.status.as_ref()).await
            }
            "NetbirdIdentityProvider" => {
                claimants_of::<NetbirdIdentityProvider>(c, id, on, |k| k.status.as_ref()).await
            }
            "NetbirdSetupKey" => {
                claimants_of::<NetbirdSetupKey>(c, id, on, |k| k.status.as_ref()).await
            }
            "NetbirdPolicy" => {
                claimants_of::<NetbirdPolicy>(c, id, on, |k| k.status.as_ref()).await
            }
            "NetbirdRoute" => claimants_of::<NetbirdRoute>(c, id, on, |k| k.status.as_ref()).await,
            "NetbirdNameserverGroup" => {
                claimants_of::<NetbirdNameserverGroup>(c, id, on, |k| k.status.as_ref()).await
            }
            "NetbirdNetwork" => {
                claimants_of::<NetbirdNetwork>(c, id, on, |k| k.status.as_ref()).await
            }
            other => Err(ClusterError(format!("no claims are kept for {other}"))),
        }
    }

    async fn group(&self, name: &str) -> Result<Option<RefState>, ClusterError> {
        let api: Api<NetbirdGroup> = Api::all(self.client.clone());
        Ok(api
            .get_opt(name)
            .await
            .map_err(kube_error)?
            .map(|g| ref_state(g.status.as_ref())))
    }

    async fn network(&self, namespace: &str, name: &str) -> Result<Option<RefState>, ClusterError> {
        let api: Api<NetbirdNetwork> = Api::namespaced(self.client.clone(), namespace);
        let Some(network) = api.get_opt(name).await.map_err(kube_error)? else {
            return Ok(None);
        };
        let mut state = ref_state(network.status.as_ref());
        for recorded in network.status.iter().flat_map(|s| &s.resources) {
            if let Some(spec) = network
                .spec
                .resources
                .iter()
                .find(|r| r.name == recorded.name)
            {
                state.resources.insert(
                    recorded.name.clone(),
                    ResourceRef {
                        id: recorded.id.clone(),
                        kind: resource_type(&spec.address).to_string(),
                    },
                );
            }
        }
        Ok(Some(state))
    }

    /// shortcut: counts the CRs whose status records `instance`: two
    /// created at once both apply until the webhook's one-per-instance
    /// check (by `instanceRef`) is the only guard.
    async fn account_settings_on(
        &self,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let api: Api<NetbirdAccountSettings> = Api::all(self.client.clone());
        let mut on: Vec<NetbirdAccountSettings> = api
            .list(&ListParams::default())
            .await
            .map_err(kube_error)?
            .items
            .into_iter()
            .filter(|s| s.status.as_ref().and_then(|s| s.instance.as_ref()) == Some(instance))
            .collect();
        on.sort_by(|a, b| {
            (a.creation_timestamp().map(|t| t.0), a.name_any())
                .cmp(&(b.creation_timestamp().map(|t| t.0), b.name_any()))
        });
        Ok(on.iter().map(ResourceExt::name_any).collect())
    }

    async fn instance_settings(
        &self,
        instance: &BoundInstance,
    ) -> Result<Option<InstanceSettings>, ClusterError> {
        Ok(
            match self.instances.get(instance).await.map_err(kube_error)? {
                None => None,
                Some(Resolved::Cluster(i)) => Some(InstanceSettings {
                    ready: is_ready(i.status.as_ref()),
                    default_backend: i.spec.secret_store.backend,
                    vault: i.spec.secret_store.vault.map(|v| VaultPaths {
                        mount: v.mount,
                        path_prefix: v.path_prefix,
                        path_grants: v.path_grants,
                    }),
                }),
                Some(Resolved::Local(l)) => Some(InstanceSettings {
                    ready: is_ready(l.status.as_ref()),
                    default_backend: SecretStoreBackend::Kubernetes,
                    vault: None,
                }),
            },
        )
    }

    async fn secret_value(&self, secret: &SecretKeyRef) -> Result<Option<String>, ClusterError> {
        let bytes = read_secret_key(&self.client, secret)
            .await
            .map_err(ClusterError)?;
        bytes
            .map(|b| {
                String::from_utf8(b)
                    .map(|s| s.trim_end().to_string())
                    .map_err(|_| {
                        ClusterError(format!(
                            "Secret {}/{} key {:?} is not UTF-8",
                            secret.namespace, secret.name, secret.key
                        ))
                    })
            })
            .transpose()
    }

    async fn secret_manager(&self, secret: &SecretKeyRef) -> Result<Option<String>, ClusterError> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), &secret.namespace);
        Ok(api
            .get_metadata_opt(&secret.name)
            .await
            .map_err(kube_error)?
            .and_then(|s| foreign_manager(&s.metadata)))
    }

    async fn write_secret_value(
        &self,
        secret: &SecretKeyRef,
        value: &str,
    ) -> Result<(), ClusterError> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), &secret.namespace);
        let patch = serde_json::json!({ "stringData": { &secret.key: value } });
        // A merge patch (`force` is for server-side apply only: the API
        // refuses it on any other patch).
        let params = PatchParams {
            field_manager: Some(FIELD_MANAGER.into()),
            ..Default::default()
        };
        api.patch(&secret.name, &params, &Patch::Merge(&patch))
            .await
            .map(|_| ())
            .map_err(kube_error)
    }
}

/// Who else writes a `Secret` with this metadata: an owner (ExternalSecret,
/// SealedSecret…), a `managed-by` other than this operator, Argo CD or
/// Flux tracking.
fn foreign_manager(meta: &ObjectMeta) -> Option<String> {
    if let Some(owner) = meta.owner_references.iter().flatten().next() {
        return Some(format!("its owner {} {}", owner.kind, owner.name));
    }
    let labels = meta.labels.as_ref();
    let annotations = meta.annotations.as_ref();
    if let Some(by) = labels
        .and_then(|l| l.get("app.kubernetes.io/managed-by"))
        .filter(|by| *by != MANAGED_BY)
    {
        return Some(format!("app.kubernetes.io/managed-by={by}"));
    }
    let tracked = [
        "argocd.argoproj.io/instance",
        "argocd.argoproj.io/tracking-id",
        "kustomize.toolkit.fluxcd.io/name",
        "helm.toolkit.fluxcd.io/name",
    ];
    tracked
        .into_iter()
        .find(|key| {
            labels.is_some_and(|l| l.contains_key(*key))
                || annotations.is_some_and(|a| a.contains_key(*key))
        })
        .map(|key| format!("a GitOps tool ({key})"))
}

#[async_trait::async_trait]
impl PolicySource<NamespaceRule> for KubeClusterReader {
    async fn policies(&self) -> Result<Vec<Vec<NamespaceRule>>, ClusterError> {
        let api: Api<NetbirdNamespacePolicy> = Api::all(self.client.clone());
        Ok(api
            .list(&ListParams::default())
            .await
            .map_err(kube_error)?
            .items
            .into_iter()
            .map(|p| p.spec.rules)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;

    use super::*;

    fn meta(labels: &[(&str, &str)], annotations: &[(&str, &str)]) -> ObjectMeta {
        let map = |kv: &[(&str, &str)]| {
            Some(
                kv.iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            )
        };
        ObjectMeta {
            labels: map(labels),
            annotations: map(annotations),
            ..ObjectMeta::default()
        }
    }

    #[test]
    fn a_secret_another_controller_writes_is_recognised() {
        assert_eq!(foreign_manager(&meta(&[], &[])), None);
        assert_eq!(
            foreign_manager(&meta(&[("app.kubernetes.io/managed-by", MANAGED_BY)], &[])),
            None
        );
        let mut owned = meta(&[], &[]);
        owned.owner_references = Some(vec![OwnerReference {
            kind: "ExternalSecret".into(),
            name: "netbird-token".into(),
            ..OwnerReference::default()
        }]);
        assert!(foreign_manager(&owned).is_some_and(|m| m.contains("ExternalSecret")));
        for managed in [
            meta(&[("app.kubernetes.io/managed-by", "Helm")], &[]),
            meta(&[("argocd.argoproj.io/instance", "vpn")], &[]),
            meta(
                &[],
                &[("argocd.argoproj.io/tracking-id", "vpn:/Secret:vpn/t")],
            ),
            meta(&[("kustomize.toolkit.fluxcd.io/name", "vpn")], &[]),
        ] {
            assert!(foreign_manager(&managed).is_some(), "{managed:?}");
        }
    }
}
