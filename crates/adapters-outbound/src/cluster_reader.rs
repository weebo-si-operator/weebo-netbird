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
    BoundInstance, ClusterError, ClusterReader, InstanceDirectory, InstanceSettings, PolicySource,
    RefState, VaultPaths,
};
use domain::model::{ResourceRef, resource_type};
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{ListParams, Patch, PatchParams};
use kube::{Api, Client, Resource, ResourceExt};
use weebo_kit_adapters::{Resolved, read_secret_key};
use weebo_kit_api::status::ready;

use crate::gateway_factory::{OperatorInstances, endpoint, server_key};
use crate::secret_store_factory::{FIELD_MANAGER, MANAGED_BY};

pub struct KubeClusterReader {
    client: Client,
    instances: Arc<OperatorInstances>,
    namespace: Option<String>,
}

impl KubeClusterReader {
    pub fn new(client: Client, instances: Arc<OperatorInstances>) -> Self {
        Self {
            client,
            instances,
            namespace: None,
        }
    }

    /// Lists namespaced kinds in `namespace` only (`watch.namespace`: the
    /// chart then grants a Role there, a cluster-wide list is refused).
    pub fn with_namespace(mut self, namespace: Option<String>) -> Self {
        self.namespace = namespace;
        self
    }

    /// A namespaced kind's API over the watched scope.
    fn scoped<K>(&self) -> Api<K>
    where
        K: Resource<Scope = k8s_openapi::NamespaceResourceScope, DynamicType = ()>,
    {
        match &self.namespace {
            Some(ns) => Api::namespaced(self.client.clone(), ns),
            None => Api::all(self.client.clone()),
        }
    }

    /// The NetBird server `instance` reaches ([`server_key`]), `None` when
    /// it can't be told.
    async fn server_of(&self, instance: &BoundInstance) -> Option<String> {
        let resolved = self.instances.get(instance).await.ok()??;
        endpoint(&resolved).ok().map(|e| server_key(&e.url))
    }

    /// The ids of `crs` (id, namespace, `instanceRef`, status) bound to
    /// `instance`'s NetBird server; one whose instance can't be resolved
    /// isn't counted.
    async fn on_server<'c>(
        &self,
        crs: impl Iterator<
            Item = (
                String,
                Option<String>,
                Option<&'c api::common::InstanceRef>,
                Option<&'c Status>,
            ),
        >,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let server = self.server_of(instance).await;
        let mut named = Vec::new();
        for (id, namespace, instance_ref, status) in crs {
            let recorded = status.and_then(|s| s.instance.as_ref());
            let Ok(on) = (self.instances)
                .resolve(namespace.as_deref(), instance_ref, recorded)
                .await
            else {
                continue;
            };
            if self.same_server(instance, server.as_deref(), &on).await {
                named.push(id);
            }
        }
        Ok(named)
    }

    /// Whether `other` manages the same NetBird objects as `instance`
    /// (reaching `server`): the same instance, or another one on the same
    /// server — one account per self-hosted server, so its objects too.
    async fn same_server(
        &self,
        instance: &BoundInstance,
        server: Option<&str>,
        other: &BoundInstance,
    ) -> bool {
        other == instance || (server.is_some() && self.server_of(other).await.as_deref() == server)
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
        remote_name: None,
    }
}

/// The CRs of `K` whose status records `remote_id`, with the instance
/// they record.
async fn claimants_of<K>(
    api: Api<K>,
    remote_id: &str,
    status: fn(&K) -> Option<&Status>,
) -> Result<Vec<(String, Option<BoundInstance>)>, ClusterError>
where
    K: Resource<DynamicType = ()> + Clone + std::fmt::Debug + serde::de::DeserializeOwned,
{
    Ok(api
        .list(&ListParams::default())
        .await
        .map_err(kube_error)?
        .items
        .iter()
        .filter_map(|cr| {
            let s = status(cr).filter(|s| s.remote_id.as_deref() == Some(remote_id))?;
            let name = match cr.namespace() {
                Some(ns) => format!("{}/{ns}/{}", K::kind(&()), cr.name_any()),
                None => format!("{}/{}", K::kind(&()), cr.name_any()),
            };
            Some((name, s.instance.clone()))
        })
        .collect())
}

#[async_trait::async_trait]
impl ClusterReader for KubeClusterReader {
    /// Another instance on the same NetBird server counts: its CRs own
    /// the same objects.
    async fn claimants(
        &self,
        kind: &str,
        remote_id: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let id = remote_id;
        let found = match kind {
            "NetbirdGroup" => {
                claimants_of::<NetbirdGroup>(Api::all(self.client.clone()), id, |k| {
                    k.status.as_ref()
                })
                .await
            }
            "NetbirdAccountSettings" => {
                claimants_of::<NetbirdAccountSettings>(Api::all(self.client.clone()), id, |k| {
                    k.status.as_ref()
                })
                .await
            }
            "NetbirdIdentityProvider" => {
                claimants_of::<NetbirdIdentityProvider>(Api::all(self.client.clone()), id, |k| {
                    k.status.as_ref()
                })
                .await
            }
            "NetbirdSetupKey" => {
                claimants_of::<NetbirdSetupKey>(self.scoped(), id, |k| k.status.as_ref()).await
            }
            "NetbirdPolicy" => {
                claimants_of::<NetbirdPolicy>(self.scoped(), id, |k| k.status.as_ref()).await
            }
            "NetbirdRoute" => {
                claimants_of::<NetbirdRoute>(self.scoped(), id, |k| k.status.as_ref()).await
            }
            "NetbirdNameserverGroup" => {
                claimants_of::<NetbirdNameserverGroup>(self.scoped(), id, |k| k.status.as_ref())
                    .await
            }
            "NetbirdNetwork" => {
                claimants_of::<NetbirdNetwork>(self.scoped(), id, |k| k.status.as_ref()).await
            }
            other => Err(ClusterError(format!("no claims are kept for {other}"))),
        }?;
        let server = self.server_of(instance).await;
        let mut claimants = Vec::new();
        for (name, on) in found {
            // No instance recorded: any instance.
            let same = match &on {
                None => true,
                Some(on) => self.same_server(instance, server.as_deref(), on).await,
            };
            if same {
                claimants.push(name);
            }
        }
        Ok(claimants)
    }

    async fn policies_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let api: Api<NetbirdPolicy> = self.scoped();
        let policies = api.list(&ListParams::default()).await.map_err(kube_error)?;
        let named = policies
            .items
            .iter()
            .filter(|p| p.remote_name() == name)
            .map(|p| {
                let id = format!(
                    "NetbirdPolicy/{}/{}",
                    p.namespace().unwrap_or_default(),
                    p.name_any()
                );
                (
                    id,
                    p.namespace(),
                    p.spec.instance_ref.as_ref(),
                    p.status.as_ref(),
                )
            });
        self.on_server(named, instance).await
    }

    async fn groups_named(
        &self,
        name: &str,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let api: Api<NetbirdGroup> = Api::all(self.client.clone());
        let groups = api.list(&ListParams::default()).await.map_err(kube_error)?;
        let named = groups
            .items
            .iter()
            .filter(|g| g.remote_name() == name)
            .map(|g| {
                let id = format!("NetbirdGroup/{}", g.name_any());
                (id, None, g.spec.instance_ref.as_ref(), g.status.as_ref())
            });
        self.on_server(named, instance).await
    }

    async fn group(&self, name: &str) -> Result<Option<RefState>, ClusterError> {
        let api: Api<NetbirdGroup> = Api::all(self.client.clone());
        Ok(api
            .get_opt(name)
            .await
            .map_err(kube_error)?
            .map(|g| RefState {
                remote_name: Some(g.remote_name()),
                ..ref_state(g.status.as_ref())
            }))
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

    async fn network_resource_users(
        &self,
        namespace: &str,
        network: &str,
    ) -> Result<Vec<(String, String)>, ClusterError> {
        let api: Api<NetbirdPolicy> = Api::namespaced(self.client.clone(), namespace);
        let policies = api.list(&ListParams::default()).await.map_err(kube_error)?;
        Ok(policies
            .items
            .iter()
            .flat_map(|p| {
                (p.spec.rules.iter())
                    .flat_map(|r| [&r.source_resource, &r.destination_resource])
                    .flatten()
                    .filter(|r| r.network == network)
                    .map(|r| (p.name_any(), r.resource.clone()))
            })
            .collect())
    }

    /// Every instance on the same NetBird server counts (one account per
    /// server). shortcut: counts the CRs whose status records an instance:
    /// two created at once both apply until the webhook's one-per-instance
    /// check (by `instanceRef`, blind to a second instance on the same
    /// server) is the only guard; a guard on the server needs a lease.
    async fn account_settings_on(
        &self,
        instance: &BoundInstance,
    ) -> Result<Vec<String>, ClusterError> {
        let api: Api<NetbirdAccountSettings> = Api::all(self.client.clone());
        let server = self.server_of(instance).await;
        let mut on: Vec<NetbirdAccountSettings> = Vec::new();
        for s in api
            .list(&ListParams::default())
            .await
            .map_err(kube_error)?
            .items
        {
            let bound = s.status.as_ref().and_then(|st| st.instance.as_ref());
            if let Some(bound) = bound
                && self.same_server(instance, server.as_deref(), bound).await
            {
                on.push(s);
            }
        }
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
