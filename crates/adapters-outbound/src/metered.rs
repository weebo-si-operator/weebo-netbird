//! [`MeteredGateway`]: any [`RemoteGateway`], with every NetBird call
//! counted and timed (`weebo_netbird_netbird_requests_total{operation,
//! result}`, `weebo_netbird_netbird_request_duration_seconds{operation}`)
//! and bounded per NetBird server: at most `WEEBO_NETBIRD_MAX_INFLIGHT`
//! (default [`DEFAULT_MAX_INFLIGHT`]) calls run at once against one server,
//! however many reconciles do — a startup sweep never floods it.
//!
//! NetBird's rate limit answers `429` without `Retry-After` (spike): a
//! rate-limited call pauses every call to that server, then is retried
//! after 1, 2, then 4 seconds; still limited, it fails `RateLimited` and the
//! reconcile backs off. A `429` refused the request, so retrying is safe
//! for every operation, a creation included.

use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use application::ports::{Created, GatewayError, Named, NewToken, RemoteGateway, Token};
use domain::model::{AccountSettings, Kind, Object};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram};
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// Default of `WEEBO_NETBIRD_MAX_INFLIGHT`.
pub const DEFAULT_MAX_INFLIGHT: usize = 8;

/// The counter's name: the Prometheus exporter appends `_total` to
/// counters and the unit (`_seconds`) to histograms. Starts with the
/// operator's `METRIC_PREFIX` (checked by `adapters-inbound`).
pub const REQUESTS_METRIC: &str = "weebo_netbird_netbird_requests";
const DURATION_METRIC: &str = "weebo_netbird_netbird_request_duration";

/// The pauses before each retry of a rate-limited call, seconds.
const RATE_LIMIT_BACKOFF: [u64; 3] = [1, 2, 4];

pub fn max_inflight() -> usize {
    let Ok(raw) = std::env::var("WEEBO_NETBIRD_MAX_INFLIGHT") else {
        return DEFAULT_MAX_INFLIGHT;
    };
    match raw.parse() {
        Ok(n) if n > 0 => n,
        _ => {
            tracing::warn!(
                value = %raw,
                default = DEFAULT_MAX_INFLIGHT,
                "WEEBO_NETBIRD_MAX_INFLIGHT is not a positive integer, using the default"
            );
            DEFAULT_MAX_INFLIGHT
        }
    }
}

struct Instruments {
    requests: Counter<u64>,
    duration: Histogram<f64>,
}

static INSTRUMENTS: LazyLock<Instruments> = LazyLock::new(|| {
    let meter = opentelemetry::global::meter("weebo-netbird-operator");
    Instruments {
        requests: meter
            .u64_counter(REQUESTS_METRIC)
            .with_description("NetBird API calls, by gateway operation and result")
            .build(),
        duration: meter
            .f64_histogram(DURATION_METRIC)
            .with_description("NetBird API call duration, by gateway operation")
            .with_unit("s")
            .build(),
    }
});

/// The `result` label: bounded, unlike HTTP bodies.
fn result_of<T>(result: &Result<T, GatewayError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(GatewayError::NotFound(_)) => "not_found",
        Err(GatewayError::Conflict(_)) => "conflict",
        Err(GatewayError::Refused(_)) => "refused",
        Err(GatewayError::Rejected(_)) => "rejected",
        Err(GatewayError::RateLimited(_)) => "rate_limited",
        Err(GatewayError::Unavailable(_)) => "unavailable",
        Err(GatewayError::Api(_)) => "error",
    }
}

/// What every gateway of one NetBird server shares.
pub struct Limiter {
    permits: Semaphore,
    /// No call starts before this: set by a `429`.
    paused_until: Mutex<Option<Instant>>,
}

impl Limiter {
    pub fn new(max_inflight: usize) -> Self {
        Self {
            permits: Semaphore::new(max_inflight),
            paused_until: Mutex::new(None),
        }
    }

    fn pause(&self, secs: u64) {
        let until = Instant::now().checked_add(Duration::from_secs(secs));
        let mut paused = self
            .paused_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *paused = (*paused).max(until);
    }

    async fn wait(&self) {
        let until = *self
            .paused_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(until) = until {
            tokio::time::sleep_until(until).await;
        }
    }
}

pub struct MeteredGateway {
    inner: Arc<dyn RemoteGateway>,
    /// Shared by every gateway of the same server.
    limiter: Arc<Limiter>,
}

impl MeteredGateway {
    pub fn new(inner: Arc<dyn RemoteGateway>, limiter: Arc<Limiter>) -> Self {
        Self { inner, limiter }
    }

    async fn attempt<T, F>(
        &self,
        operation: &'static str,
        call: &impl Fn() -> F,
    ) -> Result<T, GatewayError>
    where
        F: Future<Output = Result<T, GatewayError>>,
    {
        // Never closed: a failed acquire can't happen, but must not panic.
        let _permit = self.limiter.permits.acquire().await.ok();
        self.limiter.wait().await;
        let started = std::time::Instant::now();
        let result = call().await;
        let i = &*INSTRUMENTS;
        let op = KeyValue::new("operation", operation);
        i.requests.add(
            1,
            &[op.clone(), KeyValue::new("result", result_of(&result))],
        );
        i.duration.record(started.elapsed().as_secs_f64(), &[op]);
        result
    }

    async fn metered<T, F>(
        &self,
        operation: &'static str,
        call: impl Fn() -> F,
    ) -> Result<T, GatewayError>
    where
        F: Future<Output = Result<T, GatewayError>>,
    {
        for secs in RATE_LIMIT_BACKOFF {
            match self.attempt(operation, &call).await {
                Err(GatewayError::RateLimited(_)) => self.limiter.pause(secs),
                other => return other,
            }
        }
        self.attempt(operation, &call).await
    }
}

#[async_trait::async_trait]
impl RemoteGateway for MeteredGateway {
    async fn version(&self) -> Result<String, GatewayError> {
        self.metered("version", || self.inner.version()).await
    }

    async fn read(&self, kind: &Kind, id: &str) -> Result<Option<Object>, GatewayError> {
        self.metered("read", || self.inner.read(kind, id)).await
    }

    async fn ids(&self, kind: &Kind) -> Result<Vec<String>, GatewayError> {
        self.metered("ids", || self.inner.ids(kind)).await
    }

    async fn named(&self, kind: &Kind) -> Result<Vec<Named>, GatewayError> {
        self.metered("named", || self.inner.named(kind)).await
    }

    async fn create(&self, kind: &Kind, object: &Object) -> Result<Created, GatewayError> {
        self.metered("create", || self.inner.create(kind, object))
            .await
    }

    async fn update(&self, kind: &Kind, id: &str, object: &Object) -> Result<(), GatewayError> {
        self.metered("update", || self.inner.update(kind, id, object))
            .await
    }

    async fn delete(&self, kind: &Kind, id: &str) -> Result<(), GatewayError> {
        self.metered("delete", || self.inner.delete(kind, id)).await
    }

    async fn groups(&self) -> Result<Vec<Named>, GatewayError> {
        self.metered("groups", || self.inner.groups()).await
    }

    async fn peers(&self) -> Result<Vec<Named>, GatewayError> {
        self.metered("peers", || self.inner.peers()).await
    }

    async fn posture_checks(&self) -> Result<Vec<Named>, GatewayError> {
        self.metered("posture_checks", || self.inner.posture_checks())
            .await
    }

    async fn account(&self) -> Result<(String, AccountSettings), GatewayError> {
        self.metered("account", || self.inner.account()).await
    }

    async fn update_account(
        &self,
        id: &str,
        settings: &AccountSettings,
    ) -> Result<(), GatewayError> {
        self.metered("update_account", || self.inner.update_account(id, settings))
            .await
    }

    async fn dns_disabled_groups(&self) -> Result<Vec<String>, GatewayError> {
        self.metered("dns_disabled_groups", || self.inner.dns_disabled_groups())
            .await
    }

    async fn set_dns_disabled_groups(&self, groups: &[String]) -> Result<(), GatewayError> {
        self.metered("set_dns_disabled_groups", || {
            self.inner.set_dns_disabled_groups(groups)
        })
        .await
    }

    async fn service_user(&self, name: &str) -> Result<Option<String>, GatewayError> {
        self.metered("service_user", || self.inner.service_user(name))
            .await
    }

    async fn tokens(&self, user: &str) -> Result<Vec<Token>, GatewayError> {
        self.metered("tokens", || self.inner.tokens(user)).await
    }

    async fn create_token(
        &self,
        user: &str,
        name: &str,
        days: u32,
    ) -> Result<NewToken, GatewayError> {
        self.metered("create_token", || self.inner.create_token(user, name, days))
            .await
    }

    async fn delete_token(&self, user: &str, id: &str) -> Result<(), GatewayError> {
        self.metered("delete_token", || self.inner.delete_token(user, id))
            .await
    }
}
