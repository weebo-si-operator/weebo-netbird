//! Brings objects NetBird already holds (created by Terraform, by hand)
//! under the operator (RFC 0010, D14). The CRs are written first, each
//! paused by `netbird.weebo.io/import-pending: "<NetBird id>"`: the
//! operator leaves them alone. A run then, for each one, in dependency
//! order (groups first, policies last):
//!
//! 1. checks the adoption (`application::use_cases::import::plan`): the
//!    object exists, no other CR claims it, a setup key's targets already
//!    hold its value, the spec is one the operator can converge to;
//! 2. takes over a setup key's targets without rewriting them (D14);
//! 3. seeds `status.remoteId` (and what else the kind needs) and lifts the
//!    annotation — the kit's [`Adopter`].
//!
//! `dry_run` stops after 1 and reports.

pub mod targets;

use std::fmt::Debug;
use std::sync::Arc;

use adapters_outbound::{
    KubeClusterReader, NetbirdGatewayFactory, NetbirdSecretStoreFactory, OperatorInstances,
    vault_config,
};
use api::{
    NetbirdAccountSettings, NetbirdGroup, NetbirdIdentityProvider, NetbirdNameserverGroup,
    NetbirdNetwork, NetbirdPolicy, NetbirdRoute, NetbirdSetupKey,
};
use application::ports::{BoundInstance, GatewayFactory, InstanceDirectory, SecretStoreFactory};
use application::use_cases::import::{self, Importable, Look, Options, Plan, Planned, pending_id};
use application::use_cases::{Env, reconcile_setup_key};
use kube::api::{ListParams, ObjectMeta};
use kube::{Api, Client, Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use weebo_kit_adapters::{Adopter, Resolved, Summary, VaultSecretStore};
use weebo_kit_runtime::scope::KindScope;

use crate::targets::Targets;

const FIELD_MANAGER: &str = "weebo-netbird-importer";

const ADOPTER: Adopter = Adopter {
    field_manager: FIELD_MANAGER,
    annotations: api::ANNOTATIONS,
};

/// What a run is asked to do.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Report only: nothing is claimed nor adopted.
    pub dry_run: bool,
    pub import: Options,
    /// Only the CRs of this namespace (cluster-scoped kinds are always
    /// looked at).
    pub namespace: Option<String>,
    /// The ServiceAccount token the Vault Kubernetes auth logs in with (a
    /// setup key with a Vault target).
    pub vault_jwt: Option<String>,
}

/// What a run did. `lines`: the report, one entry per line.
#[derive(Debug, Default)]
pub struct Report {
    pub summary: Summary,
    /// Accepted by a dry run.
    pub planned: usize,
    pub lines: Vec<String>,
}

/// The importer, on the operator's adapters.
pub struct Importer {
    client: Client,
    instances: Arc<OperatorInstances>,
    gateways: Arc<dyn GatewayFactory>,
    cluster: KubeClusterReader,
    stores: NetbirdSecretStoreFactory,
}

impl Importer {
    pub fn new(client: Client) -> Self {
        let instances = Arc::new(OperatorInstances::new(client.clone()));
        let gateways = Arc::new(NetbirdGatewayFactory::new(
            client.clone(),
            instances.clone(),
        ));
        Self::with_gateways(client, instances, gateways)
    }

    /// Reaching NetBird through `gateways` (tests: an in-memory one).
    pub fn with_gateways(
        client: Client,
        instances: Arc<OperatorInstances>,
        gateways: Arc<dyn GatewayFactory>,
    ) -> Self {
        Self {
            gateways,
            cluster: KubeClusterReader::new(client.clone(), instances.clone()),
            stores: NetbirdSecretStoreFactory::new(client.clone(), instances.clone()),
            instances,
            client,
        }
    }

    /// Imports every CR waiting with an id, kinds in dependency order.
    pub async fn run(&self, options: &RunOptions) -> Report {
        let mut report = Report::default();
        let mut planned = Planned::default();
        self.kind::<NetbirdGroup>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdAccountSettings>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdIdentityProvider>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdSetupKey>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdNetwork>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdNameserverGroup>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdRoute>(options, &mut report, &mut planned)
            .await;
        self.kind::<NetbirdPolicy>(options, &mut report, &mut planned)
            .await;
        report
    }

    async fn kind<K: Kind>(
        &self,
        options: &RunOptions,
        report: &mut Report,
        planned: &mut Planned,
    ) {
        let api: Api<K> =
            <K::Scope as KindScope>::api(self.client.clone(), options.namespace.as_deref());
        let pending = api::ANNOTATIONS.key(weebo_kit_api::annotations::IMPORT_PENDING);
        let crs = match api.list(&ListParams::default()).await {
            Ok(list) => list.items,
            Err(e) => {
                report
                    .lines
                    .push(format!("error: listing {}: {e}", K::KIND));
                report.summary.failed = report.summary.failed.saturating_add(1);
                return;
            }
        };
        for cr in crs
            .iter()
            .filter(|cr| cr.annotations().contains_key(&pending))
        {
            let what = describe(cr);
            let Some(id) = pending_id(cr.meta()) else {
                report.lines.push(format!(
                    "error: {what}: {pending} names no NetBird id (set it to the object's id)"
                ));
                report.summary.failed = report.summary.failed.saturating_add(1);
                continue;
            };
            match self.one(cr, id, options, planned).await {
                Ok((plan, adopted)) => {
                    let verb = match adopted {
                        None => "can be adopted",
                        Some(weebo_kit_adapters::Adoption::Adopted) => "adopted",
                        Some(weebo_kit_adapters::Adoption::AlreadyBound) => "already adopted",
                    };
                    report.lines.push(format!("{what} <- {id}: {verb}"));
                    describe_plan(&plan, &mut report.lines);
                    match adopted {
                        None => report.planned = report.planned.saturating_add(1),
                        Some(a) => report.summary.record(&Ok(a)),
                    }
                }
                Err(e) => {
                    report.lines.push(format!("error: {what} <- {id}: {e}"));
                    report.summary.failed = report.summary.failed.saturating_add(1);
                }
            }
        }
    }

    /// Plans one CR; unless a dry run, claims its targets and adopts it.
    async fn one<K: Kind>(
        &self,
        cr: &K,
        id: &str,
        options: &RunOptions,
        planned: &mut Planned,
    ) -> Result<(Plan, Option<weebo_kit_adapters::Adoption>), String> {
        // Two CRs waiting for one id (another run may adopt the other one
        // meanwhile, neither seeing the other's claim yet): both refused.
        let pending = api::ANNOTATIONS.key(weebo_kit_api::annotations::IMPORT_PENDING);
        let all: Api<K> = <K::Scope as KindScope>::api(self.client.clone(), None);
        let rivals: Vec<String> = (all.list(&ListParams::default()).await)
            .map_err(|e| format!("listing {}: {e}", K::KIND))?
            .items
            .iter()
            .filter(|o| o.annotations().get(&pending).map(String::as_str) == Some(id))
            .filter(|o| o.namespace() != cr.namespace() || o.name_any() != cr.name_any())
            .map(describe)
            .collect();
        if !rivals.is_empty() {
            return Err(format!(
                "{} also wait(s) to import {id}: one CR per NetBird object, remove the annotation from all but one",
                rivals.join(", ")
            ));
        }
        let recorded = cr.status_ref().and_then(|s| s.instance.as_ref());
        let instance = self
            .instances
            .resolve(cr.namespace().as_deref(), cr.instance_ref(), recorded)
            .await
            .map_err(|e| e.to_string())?;
        let gateway = self
            .gateways
            .gateway_for(&instance)
            .await
            .map_err(|e| e.to_string())?;
        let env = Env {
            gateway: gateway.as_ref(),
            cluster: &self.cluster,
            policies: &self.cluster,
            stores: &self.stores,
            instance: &instance,
            status: &application::ports::NoRecord,
        };
        let vault = match cr.needs_vault(&self.stores, &instance).await? {
            true => Some(self.vault(&instance, options).await?),
            false => None,
        };
        let targets = Targets {
            client: &self.client,
            vault: vault.as_ref(),
        };
        let looks = cr.looks(&targets, &self.stores, &instance).await?;
        let plan = import::plan(cr, id, &env, &looks, options.import, planned)
            .await
            .map_err(|f| format!("{}: {}", f.reason.as_str(), f.message))?;
        if options.dry_run {
            return Ok((plan, None));
        }
        cr.claim(&targets, &plan).await?;
        let api: Api<K> =
            <K::Scope as KindScope>::api(self.client.clone(), cr.namespace().as_deref());
        let adopted = ADOPTER
            .adopt(
                &api,
                &bare(cr),
                id,
                serde_json::Value::Object(plan.seed.clone()),
                |k: &K| k.status_ref().and_then(|s| s.remote_id.clone()),
                false,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok((plan, Some(adopted)))
    }

    /// shortcut: logs in to Vault for each setup key with a Vault target (a
    /// handful per run); cache per instance if an import ever holds many.
    async fn vault(
        &self,
        instance: &BoundInstance,
        options: &RunOptions,
    ) -> Result<VaultSecretStore, String> {
        let spec = match self
            .instances
            .get(instance)
            .await
            .map_err(|e| e.to_string())?
        {
            Some(Resolved::Cluster(i)) => i.spec.secret_store.vault,
            _ => None,
        }
        .ok_or_else(|| format!("{instance} has no secretStore.vault"))?;
        let jwt = options.vault_jwt.as_deref().ok_or(
            "a Vault target needs --vault-jwt-file (a token of the operator's ServiceAccount)",
        )?;
        let (config, ca) = vault_config(&self.client, &spec).await?;
        VaultSecretStore::new(&config, jwt, ca.as_deref())
            .await
            .map_err(|e| e.to_string())
    }
}

/// The CR as the importer applies it: name, namespace and spec only (the
/// annotation the kit's `Adopter` adds; nothing of the server's), guarded
/// by the resourceVersion the plan read: a spec changed since is not
/// applied over (re-run the import).
fn bare<K: Kind>(cr: &K) -> K {
    let mut bare = cr.clone();
    *bare.meta_mut() = ObjectMeta {
        name: cr.meta().name.clone(),
        namespace: cr.meta().namespace.clone(),
        resource_version: cr.meta().resource_version.clone(),
        ..Default::default()
    };
    *bare.status_mut() = None;
    bare
}

fn describe<K: Resource<DynamicType = ()>>(cr: &K) -> String {
    match cr.namespace() {
        Some(ns) => format!("{} {ns}/{}", K::kind(&()), cr.name_any()),
        None => format!("{} {}", K::kind(&()), cr.name_any()),
    }
}

fn describe_plan(plan: &Plan, lines: &mut Vec<String>) {
    if !plan.drift.is_empty() {
        lines.push(format!(
            "  drift the first reconcile corrects: {}",
            plan.drift.join(", ")
        ));
    }
    for write in &plan.writes {
        lines.push(format!("  will write: {write}"));
    }
    for Look { target, key, .. } in &plan.claims {
        lines.push(format!(
            "  takes over secret target {:?} ({:?}, key {key}), value kept",
            target.name, target.backend
        ));
    }
    for warning in &plan.warnings {
        lines.push(format!("  warning: {warning}"));
    }
}

/// A kind the importer adopts: the setup key adds its secret targets.
#[async_trait::async_trait]
trait Kind:
    Importable
    + Resource<DynamicType = (), Scope: KindScope>
    + Clone
    + Debug
    + Serialize
    + DeserializeOwned
    + Send
    + Sync
    + 'static
{
    fn status_ref(&self) -> Option<&api::Status>;

    async fn needs_vault(
        &self,
        _stores: &NetbirdSecretStoreFactory,
        _instance: &BoundInstance,
    ) -> Result<bool, String> {
        Ok(false)
    }

    async fn looks(
        &self,
        _targets: &Targets<'_>,
        _stores: &NetbirdSecretStoreFactory,
        _instance: &BoundInstance,
    ) -> Result<Vec<Look>, String> {
        Ok(Vec::new())
    }

    async fn claim(&self, _targets: &Targets<'_>, _plan: &Plan) -> Result<(), String> {
        Ok(())
    }
}

macro_rules! kind {
    ($($kind:ty),+ $(,)?) => {$(
        #[async_trait::async_trait]
        impl Kind for $kind {
            fn status_ref(&self) -> Option<&api::Status> {
                self.status.as_ref()
            }
        }
    )+};
}
kind!(
    NetbirdGroup,
    NetbirdAccountSettings,
    NetbirdIdentityProvider,
    NetbirdNetwork,
    NetbirdNameserverGroup,
    NetbirdRoute,
    NetbirdPolicy,
);

/// A setup key's targets, with the key each holds its value under.
async fn key_targets(
    cr: &NetbirdSetupKey,
    stores: &NetbirdSecretStoreFactory,
    instance: &BoundInstance,
) -> Result<Vec<(api::common::SecretTarget, String)>, String> {
    let store = stores
        .store_for(instance)
        .await
        .map_err(|e| e.to_string())?;
    Ok(reconcile_setup_key::targets(cr, store.as_ref()))
}

#[async_trait::async_trait]
impl Kind for NetbirdSetupKey {
    fn status_ref(&self) -> Option<&api::Status> {
        self.status.as_ref()
    }

    async fn needs_vault(
        &self,
        stores: &NetbirdSecretStoreFactory,
        instance: &BoundInstance,
    ) -> Result<bool, String> {
        Ok(key_targets(self, stores, instance)
            .await?
            .iter()
            .any(|(t, _)| t.backend == api::common::SecretStoreBackend::Vault))
    }

    async fn looks(
        &self,
        targets: &Targets<'_>,
        stores: &NetbirdSecretStoreFactory,
        instance: &BoundInstance,
    ) -> Result<Vec<Look>, String> {
        let owner = reconcile_setup_key::owner(self);
        let mut looks = Vec::new();
        for (target, key) in key_targets(self, stores, instance).await? {
            let held = targets.look(&target, &key, &owner).await?;
            looks.push(Look { target, key, held });
        }
        Ok(looks)
    }

    async fn claim(&self, targets: &Targets<'_>, plan: &Plan) -> Result<(), String> {
        let owner = reconcile_setup_key::owner(self);
        for look in &plan.claims {
            targets.claim(look, &owner).await?;
        }
        Ok(())
    }
}
