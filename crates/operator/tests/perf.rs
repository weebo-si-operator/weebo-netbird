//! What the operator costs a cluster (weebo-kit-perf): the release binary
//! against envtest and a fake NetBird. A warm-up cycle, an idle baseline,
//! then a measured cycle — a burst of `NetbirdGroup`s, `NetbirdSetupKey`s
//! and `NetbirdPolicy`s, an idle window with all of them in place, a spec
//! churn on all of them, their deletion (`deletionPolicy: Delete`) — and a
//! final idle window, checked against the kit's small-cluster budget.
//!
//! `task perf` runs it. Tunable: `PERF_OBJECTS` (default 100 of each kind),
//! `PERF_IDLE_SECS` (default 30); `WEEBO_PERF_REPORT_ONLY=1` reports
//! without failing; `WEEBO_PERF_BASELINE=<previous json>` adds the change
//! from a previous run. The report lands in `target/perf/`.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "test helpers fail the test on purpose"
)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use api::{Instance, NetbirdGroup, NetbirdNamespacePolicy, NetbirdPolicy, NetbirdSetupKey};
use kube::api::{Api, PostParams};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use weebo_kit_perf::{BASELINE, Budget, FINAL, OperatorMetrics, PerfRun, Workload, names};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// How long kube's event `Recorder` caches an Event, plus a margin: the
/// quiet wait before each leak window.
const EVENT_CACHE_TTL: Duration = Duration::from_secs(6 * 60 + 10);

/// What a never-expiring setup key reads back with (Go's zero time).
const NEVER: &str = "0001-01-01T00:00:00Z";

/// The objects of the fake NetBird, by collection (`groups`, `policies`,
/// `setup-keys`) then id. NetBird's shapes, as the contract tests of
/// `adapters-outbound` pin them: a setup key's value in full only in the
/// creation's answer, then its first 5 characters and `****`.
struct Objects {
    by_kind: Mutex<BTreeMap<String, BTreeMap<String, Value>>>,
    next_id: AtomicU64,
}

impl Objects {
    fn new() -> Self {
        // The group every account has: what the policies and keys name.
        let all =
            json!({"id": "all", "name": "All", "issued": "api", "peers": [], "resources": []});
        Self {
            by_kind: Mutex::new(BTreeMap::from([(
                "groups".into(),
                BTreeMap::from([("all".into(), all)]),
            )])),
            next_id: AtomicU64::new(0),
        }
    }
}

impl Respond for Objects {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let segments: Vec<&str> = request.url.path().trim_matches('/').split('/').collect();
        let (kind, id) = match segments.as_slice() {
            ["api", kind] => (*kind, None),
            ["api", kind, id] => (*kind, Some(*id)),
            _ => return ResponseTemplate::new(404),
        };
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let mut by_kind = self.by_kind.lock().unwrap();
        let objects = by_kind.entry(kind.to_string()).or_default();
        let ok = |v: &Value| ResponseTemplate::new(200).set_body_json(v);
        let missing =
            ResponseTemplate::new(404).set_body_json(json!({"message": "not found", "code": 404}));
        match (request.method.as_str(), id) {
            ("GET", None) => ok(&Value::Array(objects.values().cloned().collect())),
            ("POST", None) => {
                let n = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
                let id = format!("{kind}-{n}");
                let mut object = body;
                object["id"] = id.clone().into();
                let mut answer = object.clone();
                if kind == "setup-keys" {
                    let value = format!("K{n:04}-perf-setup-key");
                    object.as_object_mut().unwrap().remove("expires_in");
                    object["expires"] = NEVER.into();
                    object["state"] = "valid".into();
                    object["revoked"] = false.into();
                    object["key"] = format!("{}****", &value[..5]).into();
                    answer = object.clone();
                    answer["key"] = value.into();
                }
                objects.insert(id, object);
                ok(&answer)
            }
            ("GET", Some(id)) => objects.get(id).map_or(missing, ok),
            // A full replace for most kinds, two fields for a setup key:
            // merged either way.
            ("PUT", Some(id)) => match objects.get_mut(id) {
                Some(object) => {
                    for (k, v) in body.as_object().into_iter().flatten() {
                        object[k] = v.clone();
                    }
                    ok(object)
                }
                None => missing,
            },
            ("DELETE", Some(id)) => match objects.remove(id) {
                Some(_) => ok(&json!({})),
                None => missing,
            },
            _ => ResponseTemplate::new(405),
        }
    }
}

/// A NetBird 0.84 whose operator token, used by the service user the
/// instance's token rotation looks for, expires long after the run.
async fn fake_netbird() -> MockServer {
    let server = MockServer::start().await;
    let ok = |v: Value| ResponseTemplate::new(200).set_body_json(v);
    Mock::given(method("GET"))
        .and(path("/api/instance/version"))
        .respond_with(ok(json!({"management_current_version": "0.84.1"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/users"))
        .respond_with(ok(json!([
            {"id": "u1", "name": "weebo-netbird-operator", "is_service_user": true},
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/users/u1/tokens"))
        .respond_with(ok(json!([{"id": "t1", "name": "operator",
            "expiration_date": "2099-01-01T00:00:00Z", "last_used": "2026-01-01T00:00:00Z"}])))
        .mount(&server)
        .await;
    Mock::given(path_regex(r"^/api/(groups|policies|setup-keys)(/[^/]+)?$"))
        .respond_with(Objects::new())
        .mount(&server)
        .await;
    server
}

fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn from<K: DeserializeOwned>(kind: &str, name: &str, spec: Value) -> K {
    let namespaced = kind != "NetbirdGroup";
    let mut metadata = json!({"name": name});
    if namespaced {
        metadata["namespace"] = "default".into();
    }
    serde_json::from_value(json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": kind,
        "metadata": metadata, "spec": spec,
    }))
    .unwrap()
}

/// `Ready: True` for the current generation.
fn converged<K: Serialize>(object: &K) -> bool {
    let o = serde_json::to_value(object).unwrap();
    o["status"]["observedGeneration"] == o["metadata"]["generation"]
        && o["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// The three kinds of a load, `n` objects each.
struct Load {
    groups: Workload<NetbirdGroup>,
    keys: Workload<NetbirdSetupKey>,
    policies: Workload<NetbirdPolicy>,
    names: Vec<String>,
}

impl Load {
    fn objects(&self) -> usize {
        3 * self.names.len()
    }

    async fn burst(&self, timeout: Duration) -> Duration {
        let groups: Vec<NetbirdGroup> = self.names.iter().map(|n| group(n)).collect();
        let keys: Vec<NetbirdSetupKey> = self.names.iter().map(|n| key(n)).collect();
        let policies: Vec<NetbirdPolicy> = self.names.iter().map(|n| policy(n)).collect();
        let started = Instant::now();
        tokio::join!(
            self.groups.create(&groups),
            self.keys.create(&keys),
            self.policies.create(&policies),
        );
        self.wait(timeout).await;
        started.elapsed()
    }

    /// A rename, a key joining a group, a new description: no change that
    /// needs a new setup key.
    async fn churn(&self, round: u32, timeout: Duration) -> Duration {
        let started = Instant::now();
        tokio::join!(
            self.groups.patch_all(&self.names, |n| {
                json!({"spec": {"displayName": format!("{n}-r{round}")}})
            }),
            self.keys.patch_all(&self.names, |_| {
                json!({"spec": {"autoGroups": [{"external": "All"}]}})
            }),
            self.policies.patch_all(&self.names, |_| {
                json!({"spec": {"description": format!("round {round}")}})
            }),
        );
        self.wait(timeout).await;
        started.elapsed()
    }

    async fn delete(&self, timeout: Duration) -> Duration {
        let started = Instant::now();
        tokio::join!(
            self.groups.delete_all(&self.names),
            self.keys.delete_all(&self.names),
            self.policies.delete_all(&self.names),
        );
        tokio::join!(
            self.groups.wait_gone(&self.names, timeout),
            self.keys.wait_gone(&self.names, timeout),
            self.policies.wait_gone(&self.names, timeout),
        );
        started.elapsed()
    }

    async fn wait(&self, timeout: Duration) {
        tokio::join!(
            self.groups.wait_all(&self.names, timeout, converged),
            self.keys.wait_all(&self.names, timeout, converged),
            self.policies.wait_all(&self.names, timeout, converged),
        );
    }
}

fn group(name: &str) -> NetbirdGroup {
    from("NetbirdGroup", name, json!({"deletionPolicy": "Delete"}))
}

/// Its value goes to the implicit target, a Secret named after it.
fn key(name: &str) -> NetbirdSetupKey {
    from(
        "NetbirdSetupKey",
        name,
        json!({"ephemeral": true, "deletionPolicy": "Delete"}),
    )
}

fn policy(name: &str) -> NetbirdPolicy {
    from(
        "NetbirdPolicy",
        name,
        json!({"deletionPolicy": "Delete", "rules": [{"name": "ssh", "bidirectional": false, "protocol": "Tcp",
            "ports": ["22"], "sources": [{"external": "All"}],
            "destinations": [{"external": "All"}]}]}),
    )
}

/// Creates every object, idles with them in place (`loaded`, when `idle`
/// is set), changes every spec, deletes them all.
async fn cycle(
    run: &mut PerfRun,
    load: &Load,
    label: &str,
    round: u32,
    idle: Option<Duration>,
    timeout: Duration,
) {
    let n = load.objects();
    run.load(&format!("{label} burst"), n, load.burst(timeout))
        .await;
    if let Some(idle) = idle {
        run.idle(&format!("{label} loaded"), idle).await;
    }
    run.load(&format!("{label} churn"), n, load.churn(round, timeout))
        .await;
    run.load(&format!("{label} delete"), n, load.delete(timeout))
        .await;
}

#[tokio::test]
#[ignore = "a perf run (minutes, release build): `task perf`"]
async fn the_operator_fits_a_small_cluster() {
    let objects = usize::try_from(env_or("PERF_OBJECTS", 100)).unwrap();
    let idle = Duration::from_secs(env_or("PERF_IDLE_SECS", 30));
    let timeout = Duration::from_secs(300);

    let cluster = testkit::envtest::start().await;
    let netbird = fake_netbird().await;
    let client = cluster.client();

    Api::<k8s_openapi::api::core::v1::Secret>::namespaced(client.clone(), "default")
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({
                "metadata": {"name": "netbird-admin"}, "stringData": {"token": "nbp_perf"},
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    Api::<Instance>::all(client.clone())
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdInstance",
                "metadata": {"name": "main"},
                "spec": {"url": netbird.uri(),
                         "tokenSecretRef": {"name": "netbird-admin", "namespace": "default",
                                            "key": "token"}},
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    // Without an Allow rule, no namespaced object is admitted.
    Api::<NetbirdNamespacePolicy>::all(client.clone())
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdNamespacePolicy",
                "metadata": {"name": "perf"},
                "spec": {"rules": [{"namespaces": ["default"],
                    "allowedKinds": ["NetbirdSetupKey", "NetbirdPolicy"],
                    "allowedGroups": ["*"], "effect": "Allow"}]},
            }))
            .unwrap(),
        )
        .await
        .unwrap();

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_weebo-netbird-operator"));
    command.env("RUST_LOG", "warn");
    let mut run = PerfRun::start(
        "weebo-netbird",
        &cluster,
        command,
        OperatorMetrics::new("weebo_netbird"),
    )
    .await;
    let load = Load {
        groups: run.workload(Api::all(client.clone())),
        keys: run.workload(Api::namespaced(client.clone(), "default")),
        policies: run.workload(Api::namespaced(client.clone(), "default")),
        names: names("perf", objects),
    };

    run.idle("startup", idle).await;
    // The warm-up is a whole cycle at full size: the baseline must follow a
    // process that already filled its caches, pools and allocator arenas to
    // what this load needs, or the next cycle's fill reads as a leak.
    cycle(&mut run, &load, "warm-up", 1, None, timeout).await;
    // Both leak windows follow the same quiet wait. kube's event `Recorder`
    // keeps every Event it published for 6 minutes (series dedup), dropped
    // by a later publish once older: past it, the cycle's first Events
    // replace the warm-up's, so both windows hold one cycle's (a bounded
    // cache must not read as a leak). Idle HTTP connections close meanwhile,
    // before either window.
    tokio::time::sleep(EVENT_CACHE_TTL).await;
    run.idle(BASELINE, idle).await;
    cycle(&mut run, &load, "cycle", 2, Some(idle), timeout).await;
    tokio::time::sleep(EVENT_CACHE_TTL).await;
    run.idle(FINAL, idle).await;

    run.finish().await.assert_within(&Budget::small_cluster());
}
