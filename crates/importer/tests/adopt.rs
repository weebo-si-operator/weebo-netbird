//! The importer against a real `kube-apiserver` (envtest) and an in-memory
//! NetBird: CRs paused with the id to take over, a dry run that changes
//! nothing, then the adoption — status seeded, annotation lifted, the
//! setup key's Secret taken over with its value untouched, a claimed id
//! and a swapped value refused.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers fail the test on purpose"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use adapters_outbound::OperatorInstances;
use api::{NetbirdGroup, NetbirdSetupKey};
use application::use_cases::import::Options;
use domain::model::{Group, Kind, Object, SetupKey, SetupKeyType};
use importer::{Importer, RunOptions};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, PostParams};
use kube::{Client, ResourceExt};
use testkit::{FakeGateway, StaticGatewayFactory};

const PENDING: &str = "netbird.weebo.io/import-pending";
const VALUE: &str = "ABCDE-0000-4000-8000-000000000000";

async fn create<K>(api: &Api<K>, value: serde_json::Value)
where
    K: kube::Resource + Clone + std::fmt::Debug + serde::Serialize + serde::de::DeserializeOwned,
{
    let cr: K = serde_json::from_value(value).expect("a valid CR");
    api.create(&PostParams::default(), &cr).await.unwrap();
}

fn key(name: &str) -> Object {
    Object::SetupKey(SetupKey {
        name: name.into(),
        key_type: SetupKeyType::Reusable,
        expires_in: None,
        never_expires: true,
        usage_limit: 0,
        ephemeral: true,
        allow_extra_dns_labels: false,
        auto_groups: vec![],
        revoked: false,
        prefix: Some("ABCDE****".into()),
        state: None,
    })
}

async fn secret(client: &Client, name: &str, value: &str) {
    let secrets: Api<Secret> = Api::namespaced(client.clone(), "default");
    let secret = Secret {
        metadata: kube::api::ObjectMeta {
            name: Some(name.into()),
            ..Default::default()
        },
        data: Some(BTreeMap::from([
            ("NB_SETUP_KEY".to_string(), ByteString(value.into())),
            ("OTHER".to_string(), ByteString(b"kept".to_vec())),
        ])),
        ..Default::default()
    };
    secrets
        .create(&PostParams::default(), &secret)
        .await
        .unwrap();
}

#[tokio::test]
async fn paused_crs_are_bound_to_their_ids_without_rotation() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    create::<api::Instance>(
        &Api::all(client.clone()),
        serde_json::json!({
            "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdInstance",
            "metadata": {"name": "main"},
            "spec": {"url": "http://127.0.0.1:1",
                     "tokenSecretRef": {"namespace": "default", "name": "token", "key": "token"}},
        }),
    )
    .await;

    // What Terraform left: a group, two keys, their values in Secrets.
    let gateway = Arc::new(FakeGateway::default());
    let group_id = gateway.seed(
        Kind::Group,
        Object::Group(Group {
            name: "devs".into(),
        }),
    );
    let key_id = gateway.seed(Kind::SetupKey, key("ci"));
    let swapped_id = gateway.seed(Kind::SetupKey, key("swapped"));
    secret(&client, "ci", VALUE).await;
    secret(&client, "swapped", "ZZZZZ-another-key").await;

    let groups: Api<NetbirdGroup> = Api::all(client.clone());
    for (name, id) in [("devs", &group_id), ("dup", &group_id)] {
        create(
            &groups,
            serde_json::json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdGroup",
                "metadata": {"name": name, "annotations": {PENDING: id}},
                "spec": {"displayName": "devs"},
            }),
        )
        .await;
    }
    let keys: Api<NetbirdSetupKey> = Api::namespaced(client.clone(), "default");
    for (name, id) in [("ci", &key_id), ("swapped", &swapped_id)] {
        create(
            &keys,
            serde_json::json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdSetupKey",
                "metadata": {"name": name, "annotations": {PENDING: id}},
                "spec": {"ephemeral": true, "secretTargets": [{"name": name}]},
            }),
        )
        .await;
    }

    let instances = Arc::new(OperatorInstances::new(client.clone()));
    let importer = Importer::with_gateways(
        client.clone(),
        instances,
        Arc::new(StaticGatewayFactory::new(gateway.clone())),
    );

    // A dry run reports, and changes nothing.
    let report = importer
        .run(&RunOptions {
            dry_run: true,
            ..Default::default()
        })
        .await;
    assert_eq!(report.planned, 3, "{:#?}", report.lines);
    assert_eq!(
        report.summary.failed, 1,
        "the swapped key: {:#?}",
        report.lines
    );
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.contains("SetupKeyValueMismatch")),
        "{:#?}",
        report.lines
    );
    let ci = keys.get("ci").await.unwrap();
    assert!(ci.annotations().contains_key(PENDING));
    assert!(ci.status.is_none());
    let secrets: Api<Secret> = Api::namespaced(client.clone(), "default");
    assert!(secrets.get("ci").await.unwrap().labels().is_empty());

    // The import.
    let report = importer
        .run(&RunOptions {
            import: Options { rotate: false },
            ..Default::default()
        })
        .await;
    assert_eq!(report.summary.adopted, 2, "{:#?}", report.lines);
    assert_eq!(report.summary.failed, 2, "{:#?}", report.lines);
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.contains("RemoteObjectClaimed")),
        "the second claim on the group: {:#?}",
        report.lines
    );

    let devs = groups.get("devs").await.unwrap();
    assert!(!devs.annotations().contains_key(PENDING));
    let status = devs.status.unwrap();
    assert_eq!(status.remote_id.as_deref(), Some(group_id.as_str()));
    assert_eq!(status.instance.unwrap().name, "main");
    assert!(
        groups
            .get("dup")
            .await
            .unwrap()
            .annotations()
            .contains_key(PENDING)
    );

    let ci = keys.get("ci").await.unwrap();
    assert!(!ci.annotations().contains_key(PENDING));
    let status = ci.status.unwrap();
    assert_eq!(status.remote_id.as_deref(), Some(key_id.as_str()));
    assert_eq!(status.key_expires_in, Some(0));
    // Taken over as is: the kit's marks added, the value not rewritten.
    let held = secrets.get("ci").await.unwrap();
    assert_eq!(
        held.labels()["app.kubernetes.io/managed-by"],
        "weebo-netbird"
    );
    assert_eq!(
        held.annotations()["netbird.weebo.io/owner"],
        "NetbirdSetupKey/default/ci"
    );
    assert_eq!(held.data.unwrap()["NB_SETUP_KEY"], ByteString(VALUE.into()));
    assert!(gateway.writes().is_empty(), "{:?}", gateway.writes());

    let swapped = keys.get("swapped").await.unwrap();
    assert!(swapped.annotations().contains_key(PENDING));
    assert!(secrets.get("swapped").await.unwrap().labels().is_empty());

    // A re-run finds nothing left with an id but the refused ones.
    let report = importer.run(&RunOptions::default()).await;
    assert_eq!(report.summary.adopted, 0, "{:#?}", report.lines);
}
