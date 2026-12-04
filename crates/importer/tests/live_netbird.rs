//! The importer against a real NetBird and a real `kube-apiserver`
//! (`task test:live-netbird`: podman, envtest): objects created through
//! the API as Terraform would, a setup key's value in a `Secret`, the CRs
//! paused with their ids; the importer binds them, then the operator's own
//! controllers reconcile them — and write nothing. Ignored by default;
//! reads `NETBIRD_URL`, `NETBIRD_TOKEN`, `WEEBO_METRICS_ADDR`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers fail the test on purpose"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use adapters_inbound::controller::{self, Ctx, Shutdown, kinds};
use adapters_outbound::{
    KubeClusterReader, NetbirdGateway, NetbirdGatewayFactory, NetbirdSecretStoreFactory,
    OperatorInstances,
};
use api::{
    NetbirdAccountSettings, NetbirdGroup, NetbirdNameserverGroup, NetbirdNamespacePolicy,
    NetbirdNetwork, NetbirdPolicy, NetbirdRoute, NetbirdSetupKey,
};
use application::ports::RemoteGateway;
use domain::model::*;
use importer::{Importer, RunOptions};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, PostParams};
use kube::runtime::events::{Recorder, Reporter};
use kube::{Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use weebo_kit_runtime::{Health, WatchScope, telemetry};

const PENDING: &str = "netbird.weebo.io/import-pending";
const TIMEOUT: Duration = Duration::from_secs(180);
const POLL: Duration = Duration::from_millis(500);

fn gateway() -> NetbirdGateway {
    let url = std::env::var("NETBIRD_URL").expect("NETBIRD_URL");
    let token = std::env::var("NETBIRD_TOKEN").expect("NETBIRD_TOKEN");
    let http = netbird_client::Client::http_client(None, false).unwrap();
    NetbirdGateway::new(netbird_client::Client::new(&url, token, http).unwrap())
}

/// Unique per run: NetBird keeps names unique account-wide.
fn n(name: &str) -> String {
    use std::sync::OnceLock;
    static RUN: OnceLock<u128> = OnceLock::new();
    let run = RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    });
    format!("{name}-{}", run % 1_000_000_000)
}

async fn apply<K>(api: &Api<K>, value: serde_json::Value)
where
    K: Resource + Clone + std::fmt::Debug + Serialize + DeserializeOwned,
{
    let cr: K = serde_json::from_value(value).expect("a valid CR");
    api.create(&PostParams::default(), &cr).await.unwrap();
}

/// A CR paused on `id`.
fn paused(
    kind: &str,
    name: &str,
    namespaced: bool,
    id: &str,
    spec: serde_json::Value,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({"name": name, "annotations": {PENDING: id}});
    if namespaced {
        metadata["namespace"] = "default".into();
    }
    serde_json::json!({
        "apiVersion": "netbird.weebo.io/v1alpha1", "kind": kind,
        "metadata": metadata, "spec": spec,
    })
}

/// Waits for `Ready: True` on `name`; returns its `remoteId`.
async fn ready<K>(api: &Api<K>, name: &str, status: fn(&K) -> Option<&api::Status>) -> String
where
    K: Resource + Clone + std::fmt::Debug + DeserializeOwned,
{
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let cr = api.get(name).await.unwrap();
            if let Some(s) = status(&cr)
                && weebo_kit_api::status::ready(&s.conditions).is_some_and(|c| c.status == "True")
            {
                return s.remote_id.clone().unwrap();
            }
            tokio::time::sleep(POLL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name} not Ready within {TIMEOUT:?}"))
}

#[tokio::test]
#[ignore = "needs a NetBird server: task test:live-netbird"]
async fn terraform_objects_are_imported_and_reconciled_without_a_write() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let telemetry = telemetry::init(controller::FIELD_MANAGER).unwrap();
    telemetry.serve_metrics().await.unwrap();
    let gw = gateway();

    // What Terraform created.
    let devs = gw
        .create(&Kind::Group, &Object::Group(Group { name: n("devs") }))
        .await
        .unwrap()
        .id;
    let key = gw
        .create(
            &Kind::SetupKey,
            &Object::SetupKey(SetupKey {
                name: n("ci"),
                key_type: SetupKeyType::Reusable,
                expires_in: Some(0),
                never_expires: true,
                usage_limit: 0,
                ephemeral: true,
                allow_extra_dns_labels: false,
                auto_groups: vec![devs.clone()],
                revoked: false,
                prefix: None,
                state: None,
            }),
        )
        .await
        .unwrap();
    let value = key.secret.clone().unwrap();
    let net = gw
        .create(
            &Kind::Network,
            &Object::Network(Network {
                name: n("home"),
                description: "lab".into(),
            }),
        )
        .await
        .unwrap()
        .id;
    let resource = gw
        .create(
            &Kind::NetworkResource {
                network: net.clone(),
            },
            &Object::NetworkResource(NetworkResource {
                name: n("nas"),
                description: String::new(),
                address: "192.168.77.10".into(),
                enabled: true,
                groups: vec![devs.clone()],
            }),
        )
        .await
        .unwrap()
        .id;
    gw.create(
        &Kind::NetworkRouter {
            network: net.clone(),
        },
        &Object::NetworkRouter(NetworkRouter {
            peer: String::new(),
            peer_groups: vec![devs.clone()],
            metric: 9999,
            masquerade: true,
            enabled: true,
        }),
    )
    .await
    .unwrap();
    let policy = gw
        .create(
            &Kind::Policy,
            &Object::Policy(Policy {
                name: n("ssh"),
                description: String::new(),
                enabled: true,
                rules: vec![PolicyRule {
                    name: "ssh".into(),
                    description: String::new(),
                    enabled: true,
                    action: Action::Accept,
                    bidirectional: false,
                    protocol: Protocol::Tcp,
                    ports: vec!["22".into()],
                    port_ranges: vec![],
                    sources: vec![devs.clone()],
                    destinations: vec![],
                    source_resource: None,
                    destination_resource: Some(ResourceRef {
                        id: resource.clone(),
                        kind: "host".into(),
                    }),
                    authorized_groups: Default::default(),
                }],
                source_posture_checks: None,
            }),
        )
        .await
        .unwrap()
        .id;
    let route_net = n("corp");
    let route = gw
        .create(
            &Kind::Route,
            &Object::Route(Route {
                description: String::new(),
                network_id: route_net.clone(),
                enabled: true,
                peer: String::new(),
                peer_groups: vec![devs.clone()],
                network: String::new(),
                domains: vec!["corp.example".into()],
                metric: 9999,
                masquerade: true,
                groups: vec![devs.clone()],
                access_control_groups: vec![],
                keep_route: true,
                skip_auto_apply: false,
            }),
        )
        .await
        .unwrap()
        .id;
    let nameservers = gw
        .create(
            &Kind::NameserverGroup,
            &Object::NameserverGroup(NameserverGroup {
                name: n("dns"),
                description: String::new(),
                nameservers: vec![Nameserver {
                    ip: "10.77.0.53".into(),
                    port: 53,
                }],
                enabled: true,
                groups: vec![devs.clone()],
                primary: false,
                domains: vec!["corp.example".into()],
                search_domains_enabled: false,
            }),
        )
        .await
        .unwrap()
        .id;
    let (account, settings) = gw.account().await.unwrap();

    // The cluster: the instance, a policy for `default`, the key's Secret.
    let cluster = testkit::envtest::start().await;
    let client = cluster.client();
    let secrets: Api<Secret> = Api::namespaced(client.clone(), "default");
    let token = std::env::var("NETBIRD_TOKEN").unwrap();
    for (name, data) in [
        ("netbird-token", BTreeMap::from([("token", token.as_str())])),
        ("ci-key", BTreeMap::from([("NB_SETUP_KEY", value.as_str())])),
    ] {
        let secret = Secret {
            metadata: kube::api::ObjectMeta {
                name: Some(name.into()),
                ..Default::default()
            },
            data: Some(
                data.into_iter()
                    .map(|(k, v)| (k.to_string(), ByteString(v.into())))
                    .collect(),
            ),
            ..Default::default()
        };
        secrets
            .create(&PostParams::default(), &secret)
            .await
            .unwrap();
    }
    apply::<api::Instance>(
        &Api::all(client.clone()),
        serde_json::json!({
            "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdInstance",
            "metadata": {"name": "main"},
            "spec": {"url": std::env::var("NETBIRD_URL").unwrap(),
                     "tokenSecretRef": {"namespace": "default", "name": "netbird-token", "key": "token"},
                     "tokenRotation": {"enabled": false}},
        }),
    )
    .await;
    apply::<NetbirdNamespacePolicy>(
        &Api::all(client.clone()),
        serde_json::json!({
            "apiVersion": "netbird.weebo.io/v1alpha1", "kind": "NetbirdNamespacePolicy",
            "metadata": {"name": "default"},
            "spec": {"rules": [{"namespaces": ["default"], "allowedKinds": [
                "NetbirdSetupKey", "NetbirdPolicy", "NetbirdRoute",
                "NetbirdNameserverGroup", "NetbirdNetwork"]}]},
        }),
    )
    .await;

    // The CRs, written to match, each paused on its id.
    let devs_ref = serde_json::json!([{"name": "devs"}]);
    let groups: Api<NetbirdGroup> = Api::all(client.clone());
    apply(
        &groups,
        paused(
            "NetbirdGroup",
            "devs",
            false,
            &devs,
            serde_json::json!({"displayName": n("devs")}),
        ),
    )
    .await;
    let account_settings: Api<NetbirdAccountSettings> = Api::all(client.clone());
    let mut spec = serde_json::json!({});
    if let Some(range) = &settings.network_range {
        spec["networkRange"] = range.clone().into();
    }
    apply(
        &account_settings,
        paused("NetbirdAccountSettings", "main", false, &account, spec),
    )
    .await;
    let keys: Api<NetbirdSetupKey> = Api::namespaced(client.clone(), "default");
    apply(
        &keys,
        paused(
            "NetbirdSetupKey",
            "ci",
            true,
            &key.id,
            serde_json::json!({
                "displayName": n("ci"), "ephemeral": true, "autoGroups": devs_ref,
                "secretTargets": [{"name": "ci-key"}],
            }),
        ),
    )
    .await;
    let networks: Api<NetbirdNetwork> = Api::namespaced(client.clone(), "default");
    apply(
        &networks,
        paused(
            "NetbirdNetwork",
            "home",
            true,
            &net,
            serde_json::json!({
                "displayName": n("home"), "description": "lab",
                "resources": [{"name": n("nas"), "address": "192.168.77.10", "groups": devs_ref}],
                "routers": [{"name": "devs", "peerGroups": devs_ref}],
            }),
        ),
    )
    .await;
    let policies: Api<NetbirdPolicy> = Api::namespaced(client.clone(), "default");
    apply(
        &policies,
        paused(
            "NetbirdPolicy",
            "ssh",
            true,
            &policy,
            serde_json::json!({
                "displayName": n("ssh"),
                "rules": [{"name": "ssh", "bidirectional": false, "protocol": "Tcp", "ports": ["22"], "sources": devs_ref,
                           "destinationResource": {"network": "home", "resource": n("nas")}}],
            }),
        ),
    )
    .await;
    let routes: Api<NetbirdRoute> = Api::namespaced(client.clone(), "default");
    apply(
        &routes,
        paused(
            "NetbirdRoute",
            "corp",
            true,
            &route,
            serde_json::json!({
                "networkId": route_net, "peerGroups": devs_ref, "domains": ["corp.example"],
                "groups": devs_ref, "keepRoute": true,
            }),
        ),
    )
    .await;
    let dns: Api<NetbirdNameserverGroup> = Api::namespaced(client.clone(), "default");
    apply(
        &dns,
        paused(
            "NetbirdNameserverGroup",
            "dns",
            true,
            &nameservers,
            serde_json::json!({
                "displayName": n("dns"), "nameservers": [{"ip": "10.77.0.53"}],
                "groups": devs_ref, "domains": ["corp.example"],
            }),
        ),
    )
    .await;

    // The import: a dry run, then for real.
    let importer = Importer::new(client.clone());
    let report = importer
        .run(&RunOptions {
            dry_run: true,
            ..Default::default()
        })
        .await;
    println!("{}", report.lines.join("\n"));
    assert_eq!((report.planned, report.summary.failed), (7, 0));
    // The specs match: no drift to correct, nothing to write.
    let reported: Vec<&String> = (report.lines.iter())
        .filter(|l| l.contains("drift") || l.contains("will write") || l.contains("warning"))
        .collect();
    assert!(reported.is_empty(), "{reported:#?}");
    let report = importer.run(&RunOptions::default()).await;
    println!("{}", report.lines.join("\n"));
    assert_eq!((report.summary.adopted, report.summary.failed), (7, 0));
    let ci = keys.get("ci").await.unwrap();
    assert!(!ci.annotations().contains_key(PENDING));
    assert_eq!(
        ci.status.unwrap().remote_id.as_deref(),
        Some(key.id.as_str())
    );

    // The operator takes over.
    let instances = Arc::new(OperatorInstances::new(client.clone()));
    let reader = Arc::new(KubeClusterReader::new(client.clone(), instances.clone()));
    let ctx = Arc::new(Ctx {
        client: client.clone(),
        gateways: Arc::new(NetbirdGatewayFactory::new(
            client.clone(),
            instances.clone(),
        )),
        cluster: reader.clone(),
        policies: reader,
        stores: Arc::new(NetbirdSecretStoreFactory::new(
            client.clone(),
            instances.clone(),
        )),
        instances,
        recorder: Recorder::new(
            client.clone(),
            Reporter {
                controller: controller::FIELD_MANAGER.into(),
                instance: None,
            },
        ),
        shutdown: Shutdown::never(),
        health: Arc::new(Health::default()),
        scope: WatchScope::cluster(),
        watches: Default::default(),
    });
    tokio::spawn(controller::instance::run(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdGroup>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdAccountSettings>(
        client.clone(),
        ctx.clone(),
    ));
    tokio::spawn(kinds::run::<NetbirdSetupKey>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdNetwork>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdPolicy>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdRoute>(client.clone(), ctx.clone()));
    tokio::spawn(kinds::run::<NetbirdNameserverGroup>(client.clone(), ctx));

    assert_eq!(ready(&groups, "devs", |c| c.status.as_ref()).await, devs);
    assert_eq!(
        ready(&account_settings, "main", |c| c.status.as_ref()).await,
        account
    );
    assert_eq!(ready(&keys, "ci", |c| c.status.as_ref()).await, key.id);
    assert_eq!(ready(&networks, "home", |c| c.status.as_ref()).await, net);
    assert_eq!(ready(&policies, "ssh", |c| c.status.as_ref()).await, policy);
    assert_eq!(ready(&routes, "corp", |c| c.status.as_ref()).await, route);
    assert_eq!(ready(&dns, "dns", |c| c.status.as_ref()).await, nameservers);

    // No rotation: the same key, the same value.
    let Some(Object::SetupKey(read)) = gw.read(&Kind::SetupKey, &key.id).await.unwrap() else {
        panic!("the imported key is gone")
    };
    assert!(matches_prefix(&value, read.prefix.as_deref().unwrap()));
    let held = secrets.get("ci-key").await.unwrap();
    assert_eq!(held.data.unwrap()["NB_SETUP_KEY"], ByteString(value.into()));

    // And nothing written to NetBird: no drift, no creation.
    let addr = std::env::var("WEEBO_METRICS_ADDR").expect("WEEBO_METRICS_ADDR");
    let metrics = reqwest::get(format!("http://{addr}/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("weebo_netbird_reconcile_total"),
        "the reconciles are counted: {metrics}"
    );
    let writes: Vec<&str> = metrics
        .lines()
        .filter(|l| l.starts_with("weebo_netbird_remote_writes_total"))
        .collect();
    assert!(writes.is_empty(), "{writes:#?}");
}
