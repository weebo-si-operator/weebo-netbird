//! The HTTPS router the kit's `webhook_server` serves on every replica
//! (`WEBHOOK_PORT`, default 8443): the probes — `/readyz`, `/livez`,
//! `/healthz` —, `POST /validate` (the kit's admission endpoint, deciding
//! through [`WebhookState`]) and `/scope`, the kit's `ScopeGuard`.
//!
//! `/validate` runs the reconcilers' own checks
//! (`application::use_cases::admission`), so a refused CR is refused with
//! the same reason code either side: each kind's spec rules, and — for the
//! namespaced kinds bound to a `NetbirdInstance` — the
//! `NetbirdNamespacePolicy` allow-list (D7: kinds, then groups) and a
//! setup key's Vault targets. One `NetbirdAccountSettings` per
//! `instanceRef`, one `NetbirdPolicy` per NetBird policy name and server.
//! A `NetbirdNetwork` keeps the resources a `NetbirdPolicy` of its
//! namespace names (`ResourceInUse`). Anything it doesn't understand fails closed.

use std::sync::Arc;

use api::common::{GroupRef, InstanceRef, SecretTarget};
use api::status::Status;
use application::ports::{
    BoundInstance, ClusterReader, InstanceDirectory, InstanceError, Policies, ResolveError,
};
use application::use_cases::admission::{
    check_account_settings, check_identity_provider, check_nameserver_group, check_network,
    check_policy, check_removed_resources, check_route, check_setup_key, groups_of_network,
    groups_of_policy, groups_of_route, peers_of_network, peers_of_route,
};
use application::use_cases::enforce;
use axum::Router;
use domain::Failure;
use domain::allow_list::Kind;
use domain::error::ReasonCode;
use kube::core::DynamicObject;
use kube::{Api, Client, ResourceExt};
use weebo_kit_runtime::admission::{
    Admission, Denial, ScopeGuard, VaultPaths, check_vault_targets, scope_router, typed,
};
use weebo_kit_runtime::{Health, WatchScope};

use crate::controller::{FIELD_MANAGER, FINALIZER, METRIC_PREFIX};

#[derive(Clone)]
pub struct WebhookState {
    pub policies: Arc<Policies>,
    /// Resolves the reviewed CR's instance; `None`, or an instance that
    /// can't be resolved: the CR is governed by the policies (the
    /// reconcile reports why it can't be resolved).
    pub instances: Option<Arc<dyn InstanceDirectory>>,
    /// The resolved instance's settings (Vault paths); `None`: only the
    /// reconcilers check them.
    pub cluster: Option<Arc<dyn ClusterReader>>,
    /// Lists the `NetbirdAccountSettings` (one per instance); `None`: only
    /// the reconciler checks.
    pub client: Option<Client>,
}

pub fn router(state: WebhookState, health: Arc<Health>, scope: WatchScope) -> Router {
    let guard = ScopeGuard {
        scope,
        finalizer: FINALIZER,
        annotations: api::ANNOTATIONS,
        reason: ReasonCode::LeavesWatchScope,
    };
    weebo_kit_runtime::admission::router(Arc::new(state), health, FIELD_MANAGER, METRIC_PREFIX)
        .merge(scope_router(Arc::new(guard)))
}

fn invalid(why: String) -> Denial<ReasonCode> {
    Denial::new(ReasonCode::InvalidSpec, why)
}

fn denied(failure: Failure) -> Denial<ReasonCode> {
    Denial::new(failure.reason, failure.message)
}

/// The typed CR, or a denial: an object that doesn't match its CRD.
fn parse<K: serde::de::DeserializeOwned>(object: &DynamicObject) -> Result<K, Denial<ReasonCode>> {
    typed(object).map_err(|m| invalid(m.to_string()))
}

/// What the namespaced kinds' checks read of a reviewed CR.
struct Reviewed<'a> {
    kind: Kind,
    instance_ref: Option<&'a InstanceRef>,
    status: Option<&'a Status>,
    groups: Vec<&'a GroupRef>,
    /// The single peers it names (a route's or a router's `peer`).
    peers: Vec<String>,
    targets: Vec<SecretTarget>,
}

#[async_trait::async_trait]
impl Admission for WebhookState {
    type Reason = ReasonCode;

    async fn admit(
        &self,
        kind: &str,
        namespace: &str,
        object: &DynamicObject,
    ) -> Result<(), Denial<ReasonCode>> {
        match kind {
            "NetbirdAccountSettings" => {
                let cr: api::NetbirdAccountSettings = parse(object)?;
                check_account_settings(&cr.spec).map_err(invalid)?;
                self.one_per_instance(&cr).await
            }
            "NetbirdGroup" => {
                let cr: api::NetbirdGroup = parse(object)?;
                self.unique_group_name(&cr).await
            }
            "NetbirdIdentityProvider" => {
                let cr: api::NetbirdIdentityProvider = parse(object)?;
                check_identity_provider(&cr.spec).map_err(invalid)
            }
            "NetbirdSetupKey" => {
                let cr: api::NetbirdSetupKey = parse(object)?;
                check_setup_key(&cr.spec).map_err(invalid)?;
                let targets = cr
                    .spec
                    .secret_targets
                    .iter()
                    .map(|t| t.target.clone())
                    .collect();
                self.check(
                    namespace,
                    Reviewed {
                        kind: Kind::SetupKey,
                        instance_ref: cr.spec.instance_ref.as_ref(),
                        status: cr.status.as_ref(),
                        groups: cr.spec.auto_groups.iter().collect(),
                        peers: Vec::new(),
                        targets,
                    },
                )
                .await
                .map(drop)
            }
            "NetbirdPolicy" => {
                let cr: api::NetbirdPolicy = parse(object)?;
                check_policy(&cr.spec).map_err(invalid)?;
                let reviewed = Reviewed {
                    kind: Kind::Policy,
                    instance_ref: cr.spec.instance_ref.as_ref(),
                    status: cr.status.as_ref(),
                    groups: groups_of_policy(&cr.spec),
                    peers: Vec::new(),
                    targets: Vec::new(),
                };
                match self.check(namespace, reviewed).await? {
                    Some(instance) => self.unique_policy_name(namespace, &cr, &instance).await,
                    None => Ok(()),
                }
            }
            "NetbirdRoute" => {
                let cr: api::NetbirdRoute = parse(object)?;
                check_route(&cr.spec, &cr.network_id()).map_err(invalid)?;
                self.check(
                    namespace,
                    Reviewed {
                        kind: Kind::Route,
                        instance_ref: cr.spec.instance_ref.as_ref(),
                        status: cr.status.as_ref(),
                        groups: groups_of_route(&cr.spec),
                        peers: peers_of_route(&cr.spec),
                        targets: Vec::new(),
                    },
                )
                .await
                .map(drop)
            }
            "NetbirdNameserverGroup" => {
                let cr: api::NetbirdNameserverGroup = parse(object)?;
                check_nameserver_group(&cr.spec).map_err(invalid)?;
                self.check(
                    namespace,
                    Reviewed {
                        kind: Kind::NameserverGroup,
                        instance_ref: cr.spec.instance_ref.as_ref(),
                        status: cr.status.as_ref(),
                        groups: cr.spec.groups.iter().collect(),
                        peers: Vec::new(),
                        targets: Vec::new(),
                    },
                )
                .await
                .map(drop)
            }
            "NetbirdNetwork" => {
                let cr: api::NetbirdNetwork = parse(object)?;
                check_network(&cr.spec).map_err(invalid)?;
                self.check(
                    namespace,
                    Reviewed {
                        kind: Kind::Network,
                        instance_ref: cr.spec.instance_ref.as_ref(),
                        status: cr.status.as_ref(),
                        groups: groups_of_network(&cr.spec),
                        peers: peers_of_network(&cr.spec),
                        targets: Vec::new(),
                    },
                )
                .await?;
                self.resources_kept(namespace, &cr).await
            }
            other => Err(Denial::new(
                ReasonCode::NamespaceNotAllowed,
                format!("kind {other} is not handled by this webhook"),
            )),
        }
    }

    fn undecidable(&self) -> ReasonCode {
        ReasonCode::NamespaceNotAllowed
    }
}

impl WebhookState {
    /// The D7 and secret target checks; the instance they resolved.
    async fn check(
        &self,
        namespace: &str,
        cr: Reviewed<'_>,
    ) -> Result<Option<BoundInstance>, Denial<ReasonCode>> {
        let instance = self
            .resolve(Some(namespace), cr.instance_ref, cr.status)
            .await;
        enforce(
            self.policies.as_ref(),
            self.cluster.as_deref(),
            instance.as_ref(),
            namespace,
            cr.kind,
            (cr.groups.iter().copied(), &cr.peers),
        )
        .await
        .map_err(denied)?;
        if let Some(on) = instance.as_ref().filter(|_| !cr.targets.is_empty()) {
            self.check_targets(namespace, &cr.targets, on).await?;
        }
        Ok(instance)
    }

    async fn resolve(
        &self,
        namespace: Option<&str>,
        instance_ref: Option<&InstanceRef>,
        status: Option<&Status>,
    ) -> Option<BoundInstance> {
        let directory = self.instances.as_ref()?;
        let recorded = status.and_then(|s| s.instance.as_ref());
        match directory.resolve(namespace, instance_ref, recorded).await {
            Ok(instance) => Some(instance),
            // No instance (yet): nothing to check against.
            Err(InstanceError::Resolve(
                ResolveError::NotFound { .. } | ResolveError::NoInstance,
            )) => None,
            // Fail open: the reconcile resolves again and reports it.
            Err(e) => {
                tracing::warn!(error = %e, "resolving the instance failed; left to the reconcile");
                None
            }
        }
    }

    /// The stores' Vault path rules. An instance gone or unreadable is
    /// left to the reconcile.
    async fn check_targets(
        &self,
        namespace: &str,
        targets: &[SecretTarget],
        instance: &BoundInstance,
    ) -> Result<(), Denial<ReasonCode>> {
        let Some(cluster) = &self.cluster else {
            return Ok(());
        };
        let settings = match cluster.instance_settings(instance).await {
            Ok(Some(settings)) => settings,
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::warn!(error = %e, "reading the instance's settings failed");
                return Ok(());
            }
        };
        let paths = settings.vault.as_ref().map(|v| VaultPaths {
            mount: &v.mount,
            path_prefix: &v.path_prefix,
            path_grants: &v.path_grants,
            additional_mounts: &[],
        });
        check_vault_targets(targets, Some(namespace), paths)
            .map_err(|m| Denial::new(ReasonCode::SecretTargetFailed, m))
    }

    /// No resource a `NetbirdPolicy` of the namespace names is removed
    /// (the reconcile refuses it in NetBird too). An unreadable cluster is
    /// left to the reconcile.
    async fn resources_kept(
        &self,
        namespace: &str,
        cr: &api::NetbirdNetwork,
    ) -> Result<(), Denial<ReasonCode>> {
        let Some(cluster) = &self.cluster else {
            return Ok(());
        };
        let users = match cluster
            .network_resource_users(namespace, &cr.name_any())
            .await
        {
            Ok(users) => users,
            Err(e) => {
                tracing::warn!(error = %e, "listing the NetbirdPolicies failed");
                return Ok(());
            }
        };
        check_removed_resources(&cr.spec, cr.status.as_ref(), &users)
            .map_err(|m| Denial::new(ReasonCode::ResourceInUse, m))
    }

    /// No other `NetbirdPolicy` names its NetBird policy alike on the same
    /// NetBird server (NetBird doesn't keep policy names unique; the
    /// reconcile reports the dashboard's own as `PolicyNameShared`). The
    /// cluster unreadable: left to the reconcile.
    async fn unique_policy_name(
        &self,
        namespace: &str,
        cr: &api::NetbirdPolicy,
        instance: &BoundInstance,
    ) -> Result<(), Denial<ReasonCode>> {
        let Some(cluster) = &self.cluster else {
            return Ok(());
        };
        let name = cr.remote_name();
        let itself = format!("NetbirdPolicy/{namespace}/{}", cr.name_any());
        let named = match cluster.policies_named(&name, instance).await {
            Ok(named) => named,
            Err(e) => {
                tracing::warn!(error = %e, "listing NetbirdPolicies failed");
                return Ok(());
            }
        };
        match named.into_iter().find(|other| *other != itself) {
            Some(other) => Err(Denial::new(
                ReasonCode::PolicyNameShared,
                format!(
                    "{other} already names its NetBird policy {name:?} on this NetBird \
                     server: pick another displayName"
                ),
            )),
            None => Ok(()),
        }
    }

    /// NetBird keeps group names unique, but two reconciles renaming two
    /// groups to one name at once both pass the reconcile's own check:
    /// refused here, when the other one is a `NetbirdGroup` on the same
    /// NetBird server.
    async fn unique_group_name(&self, cr: &api::NetbirdGroup) -> Result<(), Denial<ReasonCode>> {
        let Some(cluster) = &self.cluster else {
            return Ok(());
        };
        let Some(instance) = self
            .resolve(None, cr.spec.instance_ref.as_ref(), cr.status.as_ref())
            .await
        else {
            return Ok(());
        };
        let name = cr.remote_name();
        let itself = format!("NetbirdGroup/{}", cr.name_any());
        let named = match cluster.groups_named(&name, &instance).await {
            Ok(named) => named,
            Err(e) => {
                tracing::warn!(error = %e, "listing NetbirdGroups failed");
                return Ok(());
            }
        };
        match named.into_iter().find(|other| *other != itself) {
            Some(other) => Err(Denial::new(
                ReasonCode::NetbirdObjectAlreadyExists,
                format!(
                    "{other} already names its NetBird group {name:?} on this NetBird \
                     server: pick another displayName"
                ),
            )),
            None => Ok(()),
        }
    }

    /// One `NetbirdAccountSettings` per `instanceRef` (the reconciler
    /// re-checks on the resolved instance: the oldest wins).
    async fn one_per_instance(
        &self,
        cr: &api::NetbirdAccountSettings,
    ) -> Result<(), Denial<ReasonCode>> {
        let Some(client) = &self.client else {
            return Ok(());
        };
        let api: Api<api::NetbirdAccountSettings> = Api::all(client.clone());
        let others = match api.list(&Default::default()).await {
            Ok(list) => list.items,
            Err(e) => {
                tracing::warn!(error = %e, "listing NetbirdAccountSettings failed");
                return Ok(());
            }
        };
        let target =
            |s: &api::NetbirdAccountSettings| s.spec.instance_ref.as_ref().map(|r| r.name.clone());
        match others
            .iter()
            .find(|o| o.name_any() != cr.name_any() && target(o) == target(cr))
        {
            Some(other) => Err(Denial::new(
                ReasonCode::AccountSettingsConflict,
                format!(
                    "NetbirdAccountSettings {:?} already targets this instance",
                    other.name_any()
                ),
            )),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use application::test_support::FakeCluster;
    use kube::core::admission::{AdmissionResponse, AdmissionReview};

    use super::*;

    fn review(
        kind: &str,
        namespace: &str,
        spec: serde_json::Value,
    ) -> AdmissionReview<DynamicObject> {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "11111111-1111-1111-1111-111111111111",
                "kind": {"group": "netbird.weebo.io", "version": "v1alpha1", "kind": kind},
                "resource": {"group": "netbird.weebo.io", "version": "v1alpha1", "resource": "x"},
                "operation": "CREATE",
                "namespace": namespace,
                "userInfo": {},
                "object": {
                    "apiVersion": "netbird.weebo.io/v1alpha1", "kind": kind,
                    "metadata": {"name": "x", "namespace": namespace}, "spec": spec,
                },
            }
        }))
        .unwrap()
    }

    async fn run(
        cluster: FakeCluster,
        review: AdmissionReview<DynamicObject>,
    ) -> AdmissionResponse {
        let state = WebhookState {
            policies: Arc::new(cluster),
            instances: None,
            cluster: None,
            client: None,
        };
        weebo_kit_runtime::admission::handle(&state, review)
            .await
            .response
            .unwrap()
    }

    #[tokio::test]
    async fn spec_rules_and_the_namespace_policy_decide() {
        let route = serde_json::json!({"network": "0.0.0.0/0", "peerGroups": [{"name": "exit"}], "groups": [{"name": "all"}]});
        let response = run(
            FakeCluster::default(),
            review("NetbirdRoute", "vpn", route.clone()),
        )
        .await;
        assert!(response.allowed, "{:?}", response.result);

        let bad = serde_json::json!({"network": "10.0.0.0/33", "peer": "gw", "groups": [{"name": "all"}]});
        let response = run(FakeCluster::default(), review("NetbirdRoute", "vpn", bad)).await;
        assert!(!response.allowed);
        assert_eq!(response.result.reason, "InvalidSpec");

        let cluster = FakeCluster::default();
        let rule = serde_json::from_value(serde_json::json!({
            "namespaces": ["vpn"], "allowedKinds": ["NetbirdRoute"], "allowedGroups": ["all"]
        }))
        .unwrap();
        cluster.set_policies(vec![vec![rule]]);
        let response = run(cluster, review("NetbirdRoute", "vpn", route)).await;
        assert!(!response.allowed);
        assert_eq!(response.result.reason, "GroupNotAllowed");
    }

    #[tokio::test]
    async fn a_network_keeps_the_resources_a_policy_names() {
        let cluster = Arc::new(FakeCluster::default());
        cluster.add_resource_user("vpn", "x", "db-access", "db");
        let state = WebhookState {
            policies: cluster.clone(),
            instances: None,
            cluster: Some(cluster),
            client: None,
        };
        let mut review = review(
            "NetbirdNetwork",
            "vpn",
            serde_json::json!({"resources": [{"name": "web", "address": "10.0.0.2"}]}),
        );
        let object = review.request.as_mut().unwrap().object.as_mut().unwrap();
        object.data["status"] = serde_json::json!({
            "resources": [{"name": "db", "id": "r1"}, {"name": "web", "id": "r2"}]
        });
        let response = weebo_kit_runtime::admission::handle(&state, review.clone())
            .await
            .response
            .unwrap();
        assert!(!response.allowed);
        assert_eq!(response.result.reason, "ResourceInUse");
        assert!(
            response.result.message.contains("db-access"),
            "{:?}",
            response.result
        );

        // Kept, or never created (no status yet): admitted.
        let object = review.request.as_mut().unwrap().object.as_mut().unwrap();
        object.data["status"] = serde_json::json!({});
        let response = weebo_kit_runtime::admission::handle(&state, review)
            .await
            .response
            .unwrap();
        assert!(response.allowed, "{:?}", response.result);
    }
}
