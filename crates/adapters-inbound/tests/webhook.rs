//! Integration test: the admission webhook with the real instance
//! resolution and cluster reads against a real `kube-apiserver` (envtest):
//! one `NetbirdAccountSettings` per instance, a setup key's Vault targets
//! held to the instance's path rules, an instance that can't be resolved
//! left to the reconcile.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail the test on purpose"
)]

use std::sync::Arc;

use adapters_inbound::webhook::{self, WebhookState};
use adapters_outbound::{KubeClusterReader, OperatorInstances};
use kube::Client;
use kube::api::{Api, PostParams};
use kube::core::DynamicObject;
use kube::core::admission::{AdmissionResponse, AdmissionReview};
use serde_json::json;
use weebo_kit_runtime::{Health, WatchScope};

fn review(
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    spec: serde_json::Value,
) -> AdmissionReview<DynamicObject> {
    let mut metadata = json!({"name": name});
    if let Some(ns) = namespace {
        metadata["namespace"] = ns.into();
    }
    serde_json::from_value(json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "11111111-1111-1111-1111-111111111111",
            "kind": {"group": "netbird.weebo.io", "version": "v1alpha1", "kind": kind},
            "resource": {"group": "netbird.weebo.io", "version": "v1alpha1", "resource": "x"},
            "operation": "CREATE",
            "namespace": namespace.unwrap_or_default(),
            "userInfo": {},
            "object": {
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": kind,
                "metadata": metadata, "spec": spec,
            },
        }
    }))
    .unwrap()
}

async fn admit(state: &WebhookState, review: AdmissionReview<DynamicObject>) -> AdmissionResponse {
    weebo_kit_runtime::admission::handle(state, review)
        .await
        .response
        .unwrap()
}

fn denied(response: &AdmissionResponse) -> &str {
    assert!(!response.allowed, "allowed");
    &response.result.reason
}

async fn instance(client: &Client, name: &str, secret_store: serde_json::Value) {
    let api: Api<api::Instance> = Api::all(client.clone());
    let cr = serde_json::from_value(json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdInstance",
        "metadata": {"name": name},
        "spec": {"url": "http://127.0.0.1:9",
                 "tokenSecretRef": {"namespace": "default", "name": "t", "key": "t"},
                 "secretStore": secret_store},
    }))
    .unwrap();
    api.create(&PostParams::default(), &cr).await.unwrap();
}

#[tokio::test]
async fn the_webhook_reads_the_cluster() {
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    instance(&client, "plain", json!({})).await;
    instance(
        &client,
        "vault",
        json!({"vault": {"address": "http://127.0.0.1:9", "mount": "kv", "pathPrefix": "netbird", "kubernetesAuthRole": "netbird"}}),
    )
    .await;
    let settings: Api<api::NetbirdAccountSettings> = Api::all(client.clone());
    settings
        .create(
            &PostParams::default(),
            &serde_json::from_value(json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdAccountSettings",
                "metadata": {"name": "main"}, "spec": {"instanceRef": {"name": "vault"}},
            }))
            .unwrap(),
        )
        .await
        .unwrap();

    let instances = Arc::new(OperatorInstances::new(client.clone()));
    let reader = Arc::new(KubeClusterReader::new(client.clone(), instances.clone()));
    let state = WebhookState {
        policies: reader.clone(),
        instances: Some(instances),
        cluster: Some(reader),
        client: Some(client),
    };
    // The router builds on the same state.
    let _router = webhook::router(
        state.clone(),
        Arc::new(Health::default()),
        WatchScope::cluster(),
    );

    // One NetbirdAccountSettings per instance; its own update passes.
    let other = review(
        "NetbirdAccountSettings",
        None,
        "second",
        json!({"instanceRef": {"name": "vault"}}),
    );
    assert_eq!(
        denied(&admit(&state, other).await),
        "AccountSettingsConflict"
    );
    let itself = review(
        "NetbirdAccountSettings",
        None,
        "main",
        json!({"instanceRef": {"name": "vault"}}),
    );
    assert!(admit(&state, itself).await.allowed);
    let elsewhere = review(
        "NetbirdAccountSettings",
        None,
        "second",
        json!({"instanceRef": {"name": "plain"}}),
    );
    assert!(admit(&state, elsewhere).await.allowed);

    // A Vault target outside `<pathPrefix>/<namespace>/`.
    let key = |instance: Option<&str>, path: &str| {
        let mut spec = json!({"secretTargets": [{"backend": "vault", "name": "k", "path": path, "key": "NB_SETUP_KEY"}]});
        if let Some(name) = instance {
            spec["instanceRef"] = json!({"name": name});
        }
        review("NetbirdSetupKey", Some("vpn"), "k", spec)
    };
    assert_eq!(
        denied(&admit(&state, key(Some("vault"), "netbird/other-ns/k")).await),
        "SecretTargetFailed"
    );
    assert!(
        admit(&state, key(Some("vault"), "netbird/vpn/k"))
            .await
            .allowed
    );
    // A Vault target on an instance without Vault.
    assert_eq!(
        denied(&admit(&state, key(Some("plain"), "netbird/vpn/k")).await),
        "SecretTargetFailed"
    );
    // Gone, or two candidates: left to the reconcile.
    assert!(
        admit(&state, key(Some("gone"), "netbird/other-ns/k"))
            .await
            .allowed
    );
    assert!(admit(&state, key(None, "netbird/other-ns/k")).await.allowed);

    // A kind the webhook doesn't know fails closed.
    let unknown = review("NetbirdUser", Some("vpn"), "u", json!({}));
    assert_eq!(denied(&admit(&state, unknown).await), "NamespaceNotAllowed");
}
