//! Integration test: the Kubernetes-facing adapters (the gateway factory,
//! the secret store factory, the cluster reader) against a real
//! `kube-apiserver` + `etcd` (envtest): what they read of instances,
//! token and CA `Secret`s, and the other CRs, and how each failure maps.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers fail the test on purpose"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use adapters_outbound::{
    KubeClusterReader, NetbirdGatewayFactory, NetbirdSecretStoreFactory, OperatorInstances,
};
use api::common::{SecretKeyRef, SecretStoreBackend, SecretTarget};
use application::ports::{
    BoundInstance, ClusterReader, GatewayFactory, GatewayFactoryError, PolicySource, SecretOwner,
    SecretStoreFactory,
};
use domain::error::ReasonCode;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, Patch, PatchParams, PostParams};
use kube::{Client, Resource};
use serde_json::json;

const NS: &str = "default";
const OWNER: SecretOwner<'static> = SecretOwner {
    kind: "NetbirdSetupKey",
    namespace: Some(NS),
    name: "key",
    formerly: None,
};

async fn create<K>(client: &Client, object: serde_json::Value) -> K
where
    K: Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
        + Clone
        + std::fmt::Debug
        + serde::Serialize
        + serde::de::DeserializeOwned,
{
    let api: Api<K> = Api::namespaced(client.clone(), NS);
    api.create(
        &PostParams::default(),
        &serde_json::from_value(object).unwrap(),
    )
    .await
    .unwrap()
}

async fn create_cluster<K>(client: &Client, object: serde_json::Value) -> K
where
    K: Resource<DynamicType = (), Scope = k8s_openapi::ClusterResourceScope>
        + Clone
        + std::fmt::Debug
        + serde::Serialize
        + serde::de::DeserializeOwned,
{
    let api: Api<K> = Api::all(client.clone());
    api.create(
        &PostParams::default(),
        &serde_json::from_value(object).unwrap(),
    )
    .await
    .unwrap()
}

fn instance(name: &str, spec: serde_json::Value) -> serde_json::Value {
    json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdInstance",
        "metadata": {"name": name}, "spec": spec,
    })
}

fn token_ref(name: &str, key: &str) -> serde_json::Value {
    json!({"namespace": NS, "name": name, "key": key})
}

fn target(backend: SecretStoreBackend) -> SecretTarget {
    SecretTarget {
        backend,
        name: "key-secret".into(),
        ..Default::default()
    }
}

fn data() -> BTreeMap<String, String> {
    BTreeMap::from([("NB_SETUP_KEY".into(), "value".into())])
}

/// The instances every assertion below reads.
async fn seed(client: &Client) {
    let secrets: Api<Secret> = Api::namespaced(client.clone(), NS);
    for secret in [
        json!({"metadata": {"name": "token"}, "stringData": {"token": "nbp_token\n", "pem": "not a certificate"}, "data": {"bad": "/w=="}}),
        json!({"metadata": {"name": "local-token", "labels": {"netbird.weebo.io/instance-token": "true", "argocd.argoproj.io/instance": "vpn"}}, "stringData": {"token": "nbp_local"}}),
    ] {
        secrets
            .create(
                &PostParams::default(),
                &serde_json::from_value(secret).unwrap(),
            )
            .await
            .unwrap();
    }
    let url = "http://127.0.0.1:9";
    for (name, spec) in [
        (
            "nb",
            json!({"url": url, "tokenSecretRef": token_ref("token", "token"), "tls": {"insecureSkipVerify": true}}),
        ),
        (
            "no-token",
            json!({"url": url, "tokenSecretRef": token_ref("absent", "token")}),
        ),
        (
            "bad-token",
            json!({"url": url, "tokenSecretRef": token_ref("token", "bad")}),
        ),
        (
            "no-ca",
            json!({"url": url, "tokenSecretRef": token_ref("token", "token"), "tls": {"caSecretRef": token_ref("token", "ca")}}),
        ),
        (
            "bad-ca",
            json!({"url": url, "tokenSecretRef": token_ref("token", "token"), "tls": {"caSecretRef": token_ref("token", "pem")}}),
        ),
        (
            "bad-url",
            json!({"url": "not a url", "tokenSecretRef": token_ref("token", "token")}),
        ),
        (
            "vault",
            json!({"url": url, "tokenSecretRef": token_ref("token", "token"), "secretStore": {"backend": "vault", "vault": {
            "address": url, "mount": "kv", "pathPrefix": "netbird", "kubernetesAuthRole": "netbird"}}}),
        ),
        (
            "vault-no-ca",
            json!({"url": url, "tokenSecretRef": token_ref("token", "token"), "secretStore": {"vault": {
            "address": url, "mount": "kv", "kubernetesAuthRole": "netbird", "caSecretRef": token_ref("token", "ca")}}}),
        ),
    ] {
        create_cluster::<api::Instance>(client, instance(name, spec)).await;
    }
    for (name, token) in [("local", "token"), ("local-ok", "local-token")] {
        create::<api::LocalInstance>(
            client,
            json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdLocalInstance",
                "metadata": {"name": name, "namespace": NS},
                "spec": {"external": {"url": url, "tokenSecretRef": {"name": token, "key": "token"}}},
            }),
        )
        .await;
    }
}

fn factory_error(
    result: Result<Arc<dyn application::ports::RemoteGateway>, GatewayFactoryError>,
) -> GatewayFactoryError {
    match result {
        Ok(_) => panic!("a gateway was built"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn kube_adapters_read_instances_secrets_and_claims() {
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    seed(&client).await;
    let instances = Arc::new(OperatorInstances::new(client.clone()));
    let cluster_instance = BoundInstance::cluster;
    let local = |name: &str| BoundInstance::local(NS, name);

    // The gateway factory: the token read fresh, the CA, the consent label.
    let gateways = NetbirdGatewayFactory::new(client.clone(), instances.clone());
    gateways.gateway_for(&cluster_instance("nb")).await.unwrap();
    // The HTTP client is reused for the same URL and TLS options.
    gateways.gateway_for(&cluster_instance("nb")).await.unwrap();
    gateways.gateway_for(&local("local-ok")).await.unwrap();
    let cases = [
        (cluster_instance("gone"), ReasonCode::InstanceNotFound),
        (cluster_instance("no-token"), ReasonCode::TokenSecretMissing),
        (
            cluster_instance("bad-token"),
            ReasonCode::TokenSecretMissing,
        ),
        (cluster_instance("no-ca"), ReasonCode::InvalidSpec),
        (cluster_instance("bad-ca"), ReasonCode::InvalidSpec),
        (cluster_instance("bad-url"), ReasonCode::InvalidSpec),
        (local("local"), ReasonCode::TokenSecretNotAllowed),
    ];
    for (bound, reason) in cases {
        let e = factory_error(gateways.gateway_for(&bound).await);
        assert_eq!(e.reason(), reason, "{bound}: {e}");
    }

    // The secret store factory: Vault only on an instance that configures
    // it, logged in to only when a target routes there.
    let stores = NetbirdSecretStoreFactory::new(client.clone(), instances.clone());
    assert!(stores.store_for(&cluster_instance("gone")).await.is_err());
    let k8s = target(SecretStoreBackend::Kubernetes);
    let vault = target(SecretStoreBackend::Vault);
    let store = stores.store_for(&local("local-ok")).await.unwrap();
    assert_eq!(store.default_backend(), SecretStoreBackend::Kubernetes);
    store.write(&k8s, &OWNER, &data()).await.unwrap();
    assert_eq!(store.read(&k8s, &OWNER).await.unwrap(), Some(data()));
    let e = store.write(&vault, &OWNER, &data()).await.unwrap_err();
    assert!(e.0.contains("Kubernetes Secrets only"), "{e}");
    let store = stores.store_for(&cluster_instance("nb")).await.unwrap();
    let e = store.write(&vault, &OWNER, &data()).await.unwrap_err();
    assert!(e.0.contains("no secretStore.vault"), "{e}");
    let store = stores.store_for(&cluster_instance("vault")).await.unwrap();
    assert_eq!(store.default_backend(), SecretStoreBackend::Vault);
    // No Vault behind the address: the login fails, Kubernetes still works.
    assert!(store.write(&vault, &OWNER, &data()).await.is_err());
    assert!(store.exists(&k8s, &OWNER).await.unwrap());
    let store = stores
        .store_for(&cluster_instance("vault-no-ca"))
        .await
        .unwrap();
    let e = store.write(&vault, &OWNER, &data()).await.unwrap_err();
    assert!(e.0.contains("caSecretRef"), "{e}");

    // The cluster reader.
    let reader = KubeClusterReader::new(client.clone(), instances.clone());
    assert!(
        reader
            .instance_settings(&cluster_instance("gone"))
            .await
            .unwrap()
            .is_none()
    );
    let settings = reader
        .instance_settings(&cluster_instance("vault"))
        .await
        .unwrap()
        .unwrap();
    assert!(!settings.ready);
    assert_eq!(settings.default_backend, SecretStoreBackend::Vault);
    assert_eq!(settings.vault.unwrap().mount, "kv");
    let settings = reader
        .instance_settings(&local("local-ok"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settings.default_backend, SecretStoreBackend::Kubernetes);
    assert!(settings.vault.is_none());

    let key = |key: &str| SecretKeyRef {
        namespace: NS.into(),
        name: "token".into(),
        key: key.into(),
    };
    assert_eq!(
        reader.secret_value(&key("token")).await.unwrap().as_deref(),
        Some("nbp_token")
    );
    assert_eq!(reader.secret_value(&key("absent")).await.unwrap(), None);
    let e = reader.secret_value(&key("bad")).await.unwrap_err();
    assert!(e.0.contains("not UTF-8"), "{e}");
    assert_eq!(reader.secret_manager(&key("token")).await.unwrap(), None);
    assert!(
        reader
            .secret_manager(&SecretKeyRef {
                name: "local-token".into(),
                ..key("token")
            })
            .await
            .unwrap()
            .is_some_and(|m| m.contains("argocd"))
    );
    assert_eq!(
        reader
            .secret_manager(&SecretKeyRef {
                name: "absent".into(),
                ..key("k")
            })
            .await
            .unwrap(),
        None
    );
    reader
        .write_secret_value(&key("written"), "v1")
        .await
        .unwrap();
    assert_eq!(
        reader
            .secret_value(&key("written"))
            .await
            .unwrap()
            .as_deref(),
        Some("v1")
    );
    assert!(
        reader
            .write_secret_value(
                &SecretKeyRef {
                    name: "absent".into(),
                    ..key("k")
                },
                "v"
            )
            .await
            .is_err()
    );

    // Claims: a group recording `g-1` (no instance recorded: any instance).
    let groups: Api<api::NetbirdGroup> = Api::all(client.clone());
    create_cluster::<api::NetbirdGroup>(
        &client,
        json!({
            "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdGroup",
            "metadata": {"name": "admins"}, "spec": {},
        }),
    )
    .await;
    groups
        .patch_status(
            "admins",
            &PatchParams::default(),
            &Patch::Merge(json!({"status": {"remoteId": "g-1"}})),
        )
        .await
        .unwrap();
    let nb = cluster_instance("nb");
    assert_eq!(
        reader.claimants("NetbirdGroup", "g-1", &nb).await.unwrap(),
        ["NetbirdGroup/admins"]
    );
    assert!(
        reader
            .claimants("NetbirdGroup", "g-2", &nb)
            .await
            .unwrap()
            .is_empty()
    );
    for kind in [
        "NetbirdAccountSettings",
        "NetbirdIdentityProvider",
        "NetbirdSetupKey",
        "NetbirdPolicy",
        "NetbirdRoute",
        "NetbirdNameserverGroup",
        "NetbirdNetwork",
    ] {
        assert!(
            reader.claimants(kind, "g-1", &nb).await.unwrap().is_empty(),
            "{kind}"
        );
    }
    assert!(reader.claimants("NetbirdUser", "g-1", &nb).await.is_err());

    // Two instances on one NetBird server (`nb` and `vault` share their
    // URL) own the same objects; `bad-url` is another server.
    let record = |name: &'static str, id: &'static str, on: &'static str| {
        let groups = groups.clone();
        async move {
            groups
                .patch_status(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(json!({"status": {
                        "remoteId": id,
                        "instance": serde_json::to_value(BoundInstance::cluster(on)).unwrap(),
                    }})),
                )
                .await
                .unwrap();
        }
    };
    for name in ["ops", "elsewhere"] {
        create_cluster::<api::NetbirdGroup>(
            &client,
            json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdGroup",
                "metadata": {"name": name}, "spec": {},
            }),
        )
        .await;
    }
    record("ops", "g-3", "vault").await;
    record("elsewhere", "g-4", "bad-url").await;
    assert_eq!(
        reader.claimants("NetbirdGroup", "g-3", &nb).await.unwrap(),
        ["NetbirdGroup/ops"]
    );
    assert!(
        reader
            .claimants("NetbirdGroup", "g-4", &nb)
            .await
            .unwrap()
            .is_empty()
    );
    let settings: Api<api::NetbirdAccountSettings> = Api::all(client.clone());
    for (name, on) in [("main", "nb"), ("twin", "vault"), ("other", "bad-url")] {
        create_cluster::<api::NetbirdAccountSettings>(
            &client,
            json!({
                "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdAccountSettings",
                "metadata": {"name": name}, "spec": {},
            }),
        )
        .await;
        settings
            .patch_status(
                name,
                &PatchParams::default(),
                &Patch::Merge(json!({"status": {
                    "instance": serde_json::to_value(BoundInstance::cluster(on)).unwrap(),
                }})),
            )
            .await
            .unwrap();
    }
    assert_eq!(
        reader.account_settings_on(&nb).await.unwrap(),
        ["main", "twin"]
    );
    let admins = reader.group("admins").await.unwrap().unwrap();
    assert_eq!(admins.remote_id.as_deref(), Some("g-1"));
    assert!(!admins.ready);
    assert_eq!(admins.remote_name.as_deref(), Some("admins"));
    assert!(reader.network(NS, "absent").await.unwrap().is_none());
    assert!(reader.policies().await.unwrap().is_empty());

    // The policies naming a network's resources.
    create::<api::NetbirdPolicy>(
        &client,
        serde_json::json!({
            "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdPolicy",
            "metadata": {"name": "db-access", "namespace": NS},
            "spec": {"rules": [{"name": "r", "bidirectional": false, "sources": [{"name": "devs"}],
                "destinationResource": {"network": "home", "resource": "db"}}]}
        }),
    )
    .await;
    assert_eq!(
        reader.network_resource_users(NS, "home").await.unwrap(),
        [("db-access".to_string(), "db".to_string())]
    );
    assert!(
        reader
            .network_resource_users(NS, "other")
            .await
            .unwrap()
            .is_empty()
    );

    // `watch.namespace`: namespaced kinds are listed in that namespace only
    // (the chart grants a Role there, a cluster-wide list is refused).
    Api::<api::NetbirdPolicy>::namespaced(client.clone(), NS)
        .patch_status(
            "db-access",
            &PatchParams::default(),
            &Patch::Merge(json!({"status": {"remoteId": "p-1"}})),
        )
        .await
        .unwrap();
    let claim = ["NetbirdPolicy/default/db-access".to_string()];
    assert_eq!(
        reader.claimants("NetbirdPolicy", "p-1", &nb).await.unwrap(),
        claim
    );
    let scoped = |ns: &str| {
        KubeClusterReader::new(client.clone(), instances.clone()).with_namespace(Some(ns.into()))
    };
    assert_eq!(
        scoped(NS)
            .claimants("NetbirdPolicy", "p-1", &nb)
            .await
            .unwrap(),
        claim
    );
    assert!(
        scoped("team")
            .claimants("NetbirdPolicy", "p-1", &nb)
            .await
            .unwrap()
            .is_empty()
    );
    // Cluster-scoped kinds are still read cluster-wide.
    assert_eq!(
        scoped("team")
            .claimants("NetbirdGroup", "g-1", &nb)
            .await
            .unwrap(),
        reader.claimants("NetbirdGroup", "g-1", &nb).await.unwrap()
    );
}
