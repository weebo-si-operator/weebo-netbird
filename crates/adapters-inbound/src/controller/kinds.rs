//! The controller of every kind with a remote object (`NetbirdGroup`,
//! `NetbirdAccountSettings`, `NetbirdIdentityProvider`, `NetbirdSetupKey`,
//! `NetbirdPolicy`, `NetbirdRoute`, `NetbirdNameserverGroup`,
//! `NetbirdNetwork`): the finalizer, `import-pending` honoured, the CR
//! re-read before reconciling, its instance resolved and kept to what its
//! status recorded, the use-case (`application::use_cases::Reconcile`),
//! the status, the Events, the metrics.
//!
//! Deleting a CR runs its cleanup on the instance it is bound to: a
//! deletion NetBird refuses (a group still in use) keeps the finalizer and
//! is retried, never forced; `force-orphan` releases it without cleanup.

use std::fmt::Debug;
use std::sync::Arc;
use std::time::Instant;

use application::ports::{BoundInstance, InstanceError, StatusRecorder};
use application::use_cases::{Env, Outcome, Reconcile, instance_failure};
use domain::error::ReasonCode;
use domain::{Failure, RemoteWrite};
use kube::api::Api;
use kube::runtime::controller::Action;
use kube::runtime::finalizer::{Event as FinalizerEvent, finalizer};
use kube::{Client, Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use weebo_kit_runtime::events;
use weebo_kit_runtime::scope::KindScope;

use super::{Ctx, Error, FINALIZER, HasStatus, error_policy};

/// A kind this controller drives.
pub trait Kind:
    Reconcile
    + Resource<DynamicType = ()>
    + HasStatus
    + Clone
    + Debug
    + Serialize
    + DeserializeOwned
    + 'static
where
    Self::Scope: KindScope,
{
}

impl<K> Kind for K
where
    K: Reconcile
        + Resource<DynamicType = ()>
        + HasStatus
        + Clone
        + Debug
        + Serialize
        + DeserializeOwned
        + 'static,
    K::Scope: KindScope,
{
}

fn api_of<K: Kind>(client: Client, obj: &K) -> Api<K>
where
    K::Scope: KindScope,
{
    <K::Scope as KindScope>::api(client, obj.namespace().as_deref())
}

pub async fn run<K: Kind>(client: Client, ctx: Arc<Ctx>)
where
    K::Scope: KindScope,
{
    let health = ctx.health.clone();
    let results = ctx
        .watches
        .controller(ctx.scope.api::<K>(client), &ctx.scope)
        .graceful_shutdown_on(ctx.shutdown.wait())
        .run(reconcile::<K>, error_policy, ctx);
    super::drive(K::KIND, health, results).await;
}

async fn reconcile<K: Kind>(obj: Arc<K>, ctx: Arc<Ctx>) -> Result<Action, Error>
where
    K::Scope: KindScope,
{
    let api = api_of(ctx.client.clone(), obj.as_ref());
    finalizer(&api, FINALIZER, obj, |event| async {
        match event {
            FinalizerEvent::Apply(cr) => apply(&api, cr.as_ref(), &ctx).await,
            FinalizerEvent::Cleanup(cr) => {
                super::finalize(cr.as_ref(), &ctx, cleanup(&api, cr.as_ref(), &ctx)).await
            }
        }
    })
    .await
    .map_err(|e| Error::Finalizer(Box::new(e)))
}

fn env<'a>(
    ctx: &'a Ctx,
    gateway: &'a dyn application::ports::RemoteGateway,
    instance: &'a BoundInstance,
    status: &'a dyn StatusRecorder,
) -> Env<'a> {
    Env {
        gateway,
        cluster: ctx.cluster.as_ref(),
        policies: ctx.policies.as_ref(),
        stores: ctx.stores.as_ref(),
        instance,
        status,
    }
}

/// The CR's status, patched at once through the kit's `status::record`.
struct CrStatus<'a, K: Clone + Debug + DeserializeOwned> {
    api: &'a Api<K>,
    name: String,
}

#[async_trait::async_trait]
impl<K> StatusRecorder for CrStatus<'_, K>
where
    K: Clone + Debug + DeserializeOwned + Send + Sync,
{
    async fn record(&self, fields: serde_json::Value) -> Result<(), String> {
        weebo_kit_runtime::status::record(self.api, super::FIELD_MANAGER, &self.name, &fields)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

async fn apply<K: Kind>(api: &Api<K>, cr: &K, ctx: &Ctx) -> Result<Action, Error>
where
    K::Scope: KindScope,
{
    if super::import_pending(cr) {
        return Ok(Action::await_change());
    }
    // Re-read from the API server rather than trusted from the watch
    // cache: the status patch of the previous reconcile may not have
    // reached it yet, and a stale `remoteId` would recreate the object.
    let current = api.get(&cr.name_any()).await?;
    // Paused since the watch event (the importer's id set meanwhile).
    if super::import_pending(&current) {
        return Ok(Action::await_change());
    }
    let started = Instant::now();
    // A refused resolution leaves `status.instance` as it was.
    let outcome = match resolve(&current, ctx).await {
        Err(e) => Outcome::failed(instance_failure(e)),
        Ok(bound) => match ctx.gateways.gateway_for(&bound).await {
            Ok(gateway) => {
                let status = CrStatus {
                    api,
                    name: current.name_any(),
                };
                current
                    .reconcile(&env(ctx, gateway.as_ref(), &bound, &status))
                    .await
            }
            Err(e) => Outcome::failed(e),
        }
        .on(bound),
    };
    super::record_reconcile(K::KIND, started, &outcome);
    super::publish(api, &ctx.recorder, &current, &outcome).await?;
    Ok(super::requeue_after(cr, &outcome))
}

async fn cleanup<K: Kind>(api: &Api<K>, cr: &K, ctx: &Ctx) -> Result<(), Error>
where
    K::Scope: KindScope,
{
    // Fresh, like `apply`: a CR deleted right after its first reconcile
    // may still lack `remoteId` in the watch cache.
    let Some(cr) = api.get_opt(&cr.name_any()).await? else {
        return Ok(());
    };
    // Never resolved: nothing was created.
    let Some(bound) = cr.bound_instance().cloned() else {
        return Ok(());
    };
    let gateway = ctx
        .gateways
        .gateway_for(&bound)
        .await
        .map_err(|e| Error::Cleanup(Failure::from(e)))?;
    if let Some(note) = cr
        .cleanup(&env(
            ctx,
            gateway.as_ref(),
            &bound,
            &CrStatus {
                api,
                name: cr.name_any(),
            },
        ))
        .await
        .map_err(Error::Cleanup)?
    {
        super::metrics().record_write(K::KIND, RemoteWrite::Deleted);
        events::announce_change(
            &ctx.recorder,
            &cr.object_ref(&()),
            ReasonCode::Deleted,
            events::CLEANUP,
            &note,
        )
        .await;
    }
    Ok(())
}

/// The instance `cr` lives on: its `instanceRef` resolved (the kit's
/// rules), and kept to what its status recorded.
async fn resolve<K: Kind>(cr: &K, ctx: &Ctx) -> Result<BoundInstance, InstanceError>
where
    K::Scope: KindScope,
{
    ctx.instances
        .resolve(
            cr.namespace().as_deref(),
            cr.instance_ref(),
            cr.bound_instance(),
        )
        .await
}
