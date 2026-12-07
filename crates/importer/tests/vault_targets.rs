//! A setup key's Vault target taken over against scripted Vault (the
//! kit's contract-test way): the value is read, never written; the CR is
//! recorded as owner of the adopted key only, so Terraform's other keys at
//! that path survive the kit's merges.

#![expect(clippy::unwrap_used, reason = "test helpers fail the test on purpose")]

use api::common::{SecretStoreBackend, SecretTarget};
use application::ports::SecretOwner;
use application::use_cases::import::{Held, Look};
use importer::targets::Targets;
use serde_json::json;
use weebo_kit_adapters::{VaultConfig, VaultSecretStore};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OWNER: SecretOwner<'static> = SecretOwner {
    kind: "NetbirdSetupKey",
    namespace: Some("vpn"),
    name: "exit",
    formerly: None,
};
const PATH: &str = "reserved/vpn/exit-node";

fn envelope(data: serde_json::Value, auth: serde_json::Value) -> serde_json::Value {
    json!({
        "request_id": "r", "lease_id": "", "lease_duration": 0, "renewable": false,
        "data": data, "auth": auth, "wrap_info": null, "warnings": null,
    })
}

async fn vault(server: &MockServer) -> VaultSecretStore {
    // Err: another test installed it first, which is as good.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    Mock::given(method("POST"))
        .and(path("/v1/auth/kubernetes/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(envelope(
            serde_json::Value::Null,
            json!({
                "client_token": "vault-token", "accessor": "a", "policies": [],
                "token_policies": [], "metadata": {}, "lease_duration": 3600,
                "renewable": true, "entity_id": "", "token_type": "service", "orphan": true,
            }),
        )))
        .mount(server)
        .await;
    let config = VaultConfig {
        address: server.uri(),
        mount: "mv".into(),
        path_prefix: String::new(),
        path_grants: vec![weebo_kit_api::VaultPathGrant {
            paths: vec!["reserved/vpn/*".into()],
            namespaces: vec!["vpn".into()],
            ..Default::default()
        }],
        additional_mounts: vec![],
        kubernetes_auth_role: "netbird-operator".into(),
        kubernetes_auth_mount: "kubernetes".into(),
        ca_source: None,
    };
    VaultSecretStore::new(&config, "sa-jwt", None)
        .await
        .unwrap()
}

fn target() -> SecretTarget {
    SecretTarget {
        backend: SecretStoreBackend::Vault,
        name: "exit".into(),
        path: Some(PATH.into()),
        ..Default::default()
    }
}

fn metadata(owner: Option<serde_json::Value>) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(envelope(
        json!({
            "cas_required": false, "created_time": "2026-10-06T00:00:00Z",
            "current_version": 3, "custom_metadata": owner,
            "delete_version_after": "0s", "max_versions": 0, "oldest_version": 0,
            "updated_time": "2026-10-06T00:00:00Z", "versions": {},
        }),
        serde_json::Value::Null,
    ))
}

/// Terraform's data at the path: the key and a value of its own.
async fn terraform_data(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/v1/mv/data/{PATH}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(envelope(
            json!({"data": {"NB_SETUP_KEY": "ABCDE-key", "OTHER": "terraform's"},
                   "metadata": {"created_time": "2026-10-06T00:00:00Z", "custom_metadata": null,
                                "deletion_time": "", "destroyed": false, "version": 3}}),
            serde_json::Value::Null,
        )))
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_free_path_is_read_then_claimed_for_the_adopted_key_only() {
    let server = MockServer::start().await;
    let vault = vault(&server).await;
    terraform_data(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .respond_with(metadata(None))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    let client = kube::Client::try_from(kube::Config::new(server.uri().parse().unwrap())).unwrap();
    let targets = Targets {
        client: &client,
        vault: Some(&vault),
    };
    let held = targets
        .look(&target(), "NB_SETUP_KEY", &OWNER)
        .await
        .unwrap();
    assert_eq!(held, Held::Free(Some("ABCDE-key".into())));
    // The look and the claim's own check before it writes.

    Mock::given(method("POST"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .and(body_partial_json(json!({"custom_metadata": {
            "owner": "NetbirdSetupKey/vpn/exit", "owner-keys": "NB_SETUP_KEY"}})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .respond_with(metadata(Some(json!({
            "owner": "NetbirdSetupKey/vpn/exit", "owner-keys": "NB_SETUP_KEY"}))))
        .mount(&server)
        .await;
    // The value is never written.
    Mock::given(method("POST"))
        .and(path(format!("/v1/mv/data/{PATH}")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    targets
        .claim(
            &Look {
                target: target(),
                key: "NB_SETUP_KEY".into(),
                held: Held::Free(Some("ABCDE-key".into())),
            },
            &OWNER,
        )
        .await
        .unwrap();
    // Claimed: a second look finds it this CR's.
    let held = targets
        .look(&target(), "NB_SETUP_KEY", &OWNER)
        .await
        .unwrap();
    assert_eq!(held, Held::Ours(Some("ABCDE-key".into())));
}

#[tokio::test]
async fn a_path_owned_by_another_cr_is_foreign_and_one_out_of_bounds_refused() {
    let server = MockServer::start().await;
    let vault = vault(&server).await;
    terraform_data(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .respond_with(metadata(Some(
            json!({"owner": "NetbirdSetupKey/vpn/other"}),
        )))
        .mount(&server)
        .await;
    let client = kube::Client::try_from(kube::Config::new(server.uri().parse().unwrap())).unwrap();
    let targets = Targets {
        client: &client,
        vault: Some(&vault),
    };
    let held = targets
        .look(&target(), "NB_SETUP_KEY", &OWNER)
        .await
        .unwrap();
    assert_eq!(held, Held::Foreign("NetbirdSetupKey/vpn/other".into()));

    // Outside the namespace's subtree and every grant: what the operator
    // couldn't write is not taken over either.
    let mut outside = target();
    outside.path = Some("risym/other".into());
    let err = targets
        .look(&outside, "NB_SETUP_KEY", &OWNER)
        .await
        .unwrap_err();
    assert!(err.contains("risym/other"), "{err}");
}

#[tokio::test]
async fn a_path_taken_since_the_look_is_not_claimed() {
    let server = MockServer::start().await;
    let vault = vault(&server).await;
    terraform_data(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .respond_with(metadata(Some(
            json!({"owner": "NetbirdSetupKey/vpn/other"}),
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/mv/metadata/{PATH}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&server)
        .await;
    let client = kube::Client::try_from(kube::Config::new(server.uri().parse().unwrap())).unwrap();
    let targets = Targets {
        client: &client,
        vault: Some(&vault),
    };
    let looked = Look {
        target: target(),
        key: "NB_SETUP_KEY".into(),
        held: Held::Free(Some("ABCDE-key".into())),
    };
    let refused = targets.claim(&looked, &OWNER).await.unwrap_err();
    assert!(refused.contains("changed since the plan"), "{refused}");
    assert!(!refused.contains("ABCDE"), "never the value: {refused}");
}
