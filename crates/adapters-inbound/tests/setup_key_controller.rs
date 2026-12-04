//! Integration test: a real `kube-apiserver` + `etcd` (envtest), the real
//! controllers of `NetbirdGroup` (cluster-scoped) and `NetbirdSetupKey`
//! (namespaced, with a secret target), and of `NetbirdNamespacePolicy`,
//! running against it, NetBird, the cluster reads and the secret store
//! swapped for in-memory fakes.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers fail the test on purpose"
)]

use std::sync::Arc;
use std::time::Duration;

use adapters_inbound::controller::{self, Ctx, Shutdown, kinds};
use api::{NetbirdGroup, NetbirdNamespacePolicy, NetbirdSetupKey};
use application::test_support::{FakeCluster, FakeStores};
use k8s_openapi::api::core::v1::Event;
use kube::Client;
use kube::api::{Api, DeleteParams, ListParams, PostParams};
use kube::runtime::events::{Recorder, Reporter};
use testkit::{FakeGateway, StaticGatewayFactory};
use weebo_kit_runtime::{Health, WatchScope};

const TIMEOUT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(200);

fn ctx(client: Client, gateway: Arc<FakeGateway>, stores: FakeStores) -> Arc<Ctx> {
    let instances = Arc::new(StaticGatewayFactory::new(gateway).without("missing"));
    let cluster = Arc::new(FakeCluster::default());
    let stores = Arc::new(stores);
    Arc::new(Ctx {
        client: client.clone(),
        gateways: instances.clone(),
        cluster: cluster.clone(),
        policies: cluster,
        stores: stores.clone(),
        instances,
        recorder: Recorder::new(
            client,
            Reporter {
                controller: controller::FIELD_MANAGER.into(),
                instance: None,
            },
        ),
        shutdown: Shutdown::never(),
        health: Arc::new(Health::default()),
        scope: WatchScope::cluster(),
        watches: Default::default(),
    })
}

fn setup_key(name: &str, instance: &str) -> NetbirdSetupKey {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdSetupKey",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"instanceRef": {"name": instance}, "ephemeral": true},
    }))
    .expect("a valid NetbirdSetupKey")
}

/// `Ready`'s status and reason, once there is one.
fn ready(status: Option<&api::Status>) -> Option<(String, String)> {
    let c = weebo_kit_api::status::ready(&status?.conditions)?;
    Some((c.status.clone(), c.reason.clone()))
}

/// Waits for an Event of `reason` on `name`, returns its type.
async fn wait_for_event(client: &Client, namespace: &str, name: &str, reason: &str) -> String {
    let events: Api<Event> = Api::namespaced(client.clone(), namespace);
    let params = ListParams::default().fields(&format!("involvedObject.name={name}"));
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let found = events
                .list(&params)
                .await
                .expect("events must be listable")
                .items
                .into_iter()
                .find(|e| e.reason.as_deref() == Some(reason));
            if let Some(event) = found {
                return event.type_.unwrap_or_default();
            }
            tokio::time::sleep(POLL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {reason} Event on {name} within {TIMEOUT:?}"))
}

#[tokio::test]
async fn lifecycles_create_report_emit_and_delete() {
    // Another test of this binary may have installed one first.
    tracing_subscriber::fmt()
        .with_test_writer()
        .try_init()
        .unwrap_or_default();
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    let gateway = Arc::new(FakeGateway::default());
    let stores = FakeStores::default();
    let ctx = ctx(client.clone(), gateway.clone(), stores.clone());
    tokio::spawn(kinds::run::<NetbirdSetupKey>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdGroup>(client.clone(), ctx));

    // A cluster-scoped group.
    let groups: Api<NetbirdGroup> = Api::all(client.clone());
    let group: NetbirdGroup = serde_json::from_value(serde_json::json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdGroup",
        "metadata": {"name": "devs"}, "spec": {"instanceRef": {"name": "main"}},
    }))
    .expect("a valid NetbirdGroup");
    groups.create(&PostParams::default(), &group).await.unwrap();
    let group_id = testkit::polling::wait_for(&groups, "devs", TIMEOUT, POLL, |g| {
        g.status.as_ref()?.remote_id.clone()
    })
    .await;
    assert!(gateway.object(&group_id).is_some());

    // A setup key: created, its value written to the implicit target.
    let keys: Api<NetbirdSetupKey> = Api::namespaced(client.clone(), "default");
    keys.create(&PostParams::default(), &setup_key("ci", "main"))
        .await
        .unwrap();
    let key_id = testkit::polling::wait_for(&keys, "ci", TIMEOUT, POLL, |k| {
        k.status.as_ref()?.remote_id.clone()
    })
    .await;
    let synced = keys.get("ci").await.unwrap();
    assert_eq!(
        ready(synced.status.as_ref()),
        Some(("True".into(), "Reconciled".into()))
    );
    let held = stores
        .0
        .get("default/ci")
        .expect("the implicit target is written");
    assert_eq!(
        held.get("NB_SETUP_KEY"),
        gateway.key_value(&key_id).as_ref()
    );
    assert_eq!(
        wait_for_event(&client, "default", "ci", "Created").await,
        "Normal"
    );

    // An unknown instance: `Ready: False` with its reason, and a Warning.
    keys.create(&PostParams::default(), &setup_key("orphan", "missing"))
        .await
        .unwrap();
    let failed =
        testkit::polling::wait_for(&keys, "orphan", TIMEOUT, POLL, |k| ready(k.status.as_ref()))
            .await;
    assert_eq!(failed, ("False".into(), "InstanceNotFound".into()));
    assert_eq!(
        wait_for_event(&client, "default", "orphan", "InstanceNotFound").await,
        "Warning"
    );

    // Deleted: the finalizer deletes the key and its target, then lets go.
    keys.delete("ci", &DeleteParams::default()).await.unwrap();
    testkit::polling::wait_for_absence(&keys, "ci", TIMEOUT, POLL).await;
    assert!(gateway.object(&key_id).is_none());
    assert!(stores.0.get("default/ci").is_none());
    assert_eq!(
        wait_for_event(&client, "default", "ci", "Deleted").await,
        "Normal"
    );
    keys.delete("orphan", &DeleteParams::default())
        .await
        .unwrap();
    testkit::polling::wait_for_absence(&keys, "orphan", TIMEOUT, POLL).await;
    groups
        .delete("devs", &DeleteParams::default())
        .await
        .unwrap();
    testkit::polling::wait_for_absence(&groups, "devs", TIMEOUT, POLL).await;
    assert!(gateway.object(&group_id).is_none());
}

#[tokio::test]
async fn a_namespace_policy_reports_its_rules() {
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    let ctx = ctx(
        client.clone(),
        Arc::new(FakeGateway::default()),
        FakeStores::default(),
    );
    tokio::spawn(controller::namespace_policy::run(client.clone(), ctx));
    let policies: Api<NetbirdNamespacePolicy> = Api::all(client.clone());
    let policy: NetbirdNamespacePolicy = serde_json::from_value(serde_json::json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdNamespacePolicy",
        "metadata": {"name": "vpn"},
        "spec": {"rules": [{"namespaces": ["vpn"], "allowedKinds": ["NetbirdRoute"]}]},
    }))
    .expect("a valid NetbirdNamespacePolicy");
    policies
        .create(&PostParams::default(), &policy)
        .await
        .unwrap();
    let state = testkit::polling::wait_for(&policies, "vpn", TIMEOUT, POLL, |p| {
        ready(p.status.as_ref())
    })
    .await;
    assert_eq!(state.0, "True");
    policies
        .delete("vpn", &DeleteParams::default())
        .await
        .unwrap();
    testkit::polling::wait_for_absence(&policies, "vpn", TIMEOUT, POLL).await;
}
