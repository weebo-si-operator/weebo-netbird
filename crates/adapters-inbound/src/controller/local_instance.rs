//! `NetbirdLocalInstance` (namespaced): the same connectivity and token
//! check as a `NetbirdInstance`, with the token of its own namespace.
//! No finalizer either.

use std::sync::Arc;
use std::time::Instant;

use api::LocalInstance;
use application::ports::BoundInstance;
use application::use_cases::Outcome;
use application::use_cases::reconcile_instance::{InstanceToken, reconcile_instance};
use kube::api::Api;
use kube::runtime::controller::Action;
use kube::{Client, Resource, ResourceExt};

use super::{Ctx, Error, error_policy};

const KIND: &str = "NetbirdLocalInstance";

pub async fn run(client: Client, ctx: Arc<Ctx>) {
    let health = ctx.health.clone();
    let results = ctx
        .watches
        .controller(ctx.scope.api::<LocalInstance>(client), &ctx.scope)
        .graceful_shutdown_on(ctx.shutdown.wait())
        .run(reconcile, error_policy, ctx);
    super::drive(KIND, health, results).await;
}

async fn reconcile(obj: Arc<LocalInstance>, ctx: Arc<Ctx>) -> Result<Action, Error> {
    if obj.meta().deletion_timestamp.is_some() {
        return Ok(Action::await_change());
    }
    let namespace = obj.namespace().unwrap_or_default();
    let api: Api<LocalInstance> = Api::namespaced(ctx.client.clone(), &namespace);
    let started = Instant::now();
    let bound = BoundInstance::local(namespace, obj.name_any());
    let outcome = match ctx.gateways.gateway_for(&bound).await {
        Ok(gateway) => match token_of(obj.as_ref()) {
            Ok(secret) => {
                let token = InstanceToken {
                    url: obj.spec.external.as_ref().map_or("", |e| e.url.as_str()),
                    insecure_skip_verify: obj.spec.tls.insecure_skip_verify,
                    rotation: &obj.spec.token_rotation,
                    secret: &secret,
                    recorded: obj.status.as_ref().and_then(|s| s.token.as_ref()),
                };
                reconcile_instance(gateway.as_ref(), ctx.cluster.as_ref(), &token, now()).await
            }
            Err(f) => Outcome::failed(f),
        },
        Err(e) => Outcome::failed(e),
    };
    super::record_reconcile(KIND, started, &outcome);
    super::publish(&api, &ctx.recorder, obj.as_ref(), &outcome).await?;
    Ok(super::requeue_after(obj.as_ref(), &outcome))
}

/// The token Secret, in the instance's namespace.
fn token_of(obj: &LocalInstance) -> Result<api::common::SecretKeyRef, domain::Failure> {
    let namespace = obj.namespace().unwrap_or_default();
    obj.spec
        .external
        .as_ref()
        .map(|e| e.token_secret_ref.in_namespace(&namespace))
        .ok_or_else(|| application::use_cases::invalid("spec.external is required"))
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
