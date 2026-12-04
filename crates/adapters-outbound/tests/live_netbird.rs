//! The gateway against a real NetBird (`task test:live-netbird` starts
//! `netbirdio/netbird-server` with podman, bootstraps it and runs this):
//! ignored by default, reads `NETBIRD_URL` and `NETBIRD_TOKEN` (an admin
//! service user's PAT).

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers fail the test on purpose"
)]

use adapters_outbound::NetbirdGateway;
use application::ports::{GatewayError, RemoteGateway};
use domain::model::*;
use netbird_client::Client;

fn client() -> Client {
    let url = std::env::var("NETBIRD_URL").expect("NETBIRD_URL");
    let token = std::env::var("NETBIRD_TOKEN").expect("NETBIRD_TOKEN");
    let http = Client::http_client(None, false).unwrap();
    Client::new(&url, token, http).unwrap()
}

fn gateway() -> NetbirdGateway {
    NetbirdGateway::new(client())
}

/// Names unique per run: a failed run leaves its objects behind, and
/// NetBird keeps names unique (groups, network resources account-wide).
fn n(name: &str) -> String {
    use std::sync::OnceLock;
    static RUN: OnceLock<u128> = OnceLock::new();
    let run = RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    });
    format!("{name}-{run}")
}

fn group(name: &str) -> Object {
    Object::Group(Group { name: name.into() })
}

#[tokio::test]
#[ignore = "needs a NetBird server: task test:live-netbird"]
async fn every_v0_1_kind_round_trips() {
    let gw = gateway();
    let version = gw.version().await.unwrap();
    domain::version::check(&version).unwrap();

    // Groups: unique at creation, a rename keeps members.
    let g = gw
        .create(&Kind::Group, &group(&n("live-devs")))
        .await
        .unwrap()
        .id;
    let dup = gw.create(&Kind::Group, &group(&n("live-devs"))).await;
    assert!(matches!(dup, Err(GatewayError::Conflict(_))), "{dup:?}");
    gw.update(&Kind::Group, &g, &group(&n("live-devs-2")))
        .await
        .unwrap();
    assert_eq!(
        gw.read(&Kind::Group, &g).await.unwrap(),
        Some(group(&n("live-devs-2")))
    );

    // Setup key: the value once, a masked prefix after, two updatable fields.
    let desired = SetupKey {
        name: n("live-ci"),
        key_type: SetupKeyType::Reusable,
        expires_in: Some(0),
        never_expires: true,
        usage_limit: 0,
        ephemeral: true,
        allow_extra_dns_labels: false,
        auto_groups: vec![g.clone()],
        revoked: false,
        prefix: None,
        state: None,
    };
    let key = gw
        .create(&Kind::SetupKey, &Object::SetupKey(desired.clone()))
        .await
        .unwrap();
    let value = key.secret.unwrap();
    let Some(Object::SetupKey(read)) = gw.read(&Kind::SetupKey, &key.id).await.unwrap() else {
        panic!()
    };
    assert!(matches_prefix(&value, read.prefix.as_deref().unwrap()));
    assert!(
        setup_key_changes(&desired, &read, Some(0))
            .update
            .is_empty()
    );
    let mut revoked = desired.clone();
    revoked.revoked = true;
    gw.update(&Kind::SetupKey, &key.id, &Object::SetupKey(revoked.clone()))
        .await
        .unwrap();
    let Some(Object::SetupKey(read)) = gw.read(&Kind::SetupKey, &key.id).await.unwrap() else {
        panic!()
    };
    assert!(read.revoked);

    // Network with a resource and a router on the group.
    let net = gw
        .create(
            &Kind::Network,
            &Object::Network(Network {
                name: n("live-home"),
                description: "d".into(),
            }),
        )
        .await
        .unwrap()
        .id;
    let rkind = Kind::NetworkResource {
        network: net.clone(),
    };
    let resource = NetworkResource {
        name: n("nas"),
        description: String::new(),
        address: "192.168.77.10".into(),
        enabled: true,
        groups: vec![g.clone()],
    };
    let res = gw
        .create(&rkind, &Object::NetworkResource(resource.clone()))
        .await
        .unwrap()
        .id;
    let remote = gw.read(&rkind, &res).await.unwrap().unwrap();
    assert!(
        drift(&Object::NetworkResource(resource), &remote).is_empty(),
        "{remote:?}"
    );
    let router = NetworkRouter {
        peer: String::new(),
        peer_groups: vec![g.clone()],
        metric: 9999,
        masquerade: true,
        enabled: true,
    };
    let okind = Kind::NetworkRouter {
        network: net.clone(),
    };
    let ro = gw
        .create(&okind, &Object::NetworkRouter(router.clone()))
        .await
        .unwrap()
        .id;
    assert!(
        drift(
            &Object::NetworkRouter(router),
            &gw.read(&okind, &ro).await.unwrap().unwrap()
        )
        .is_empty()
    );

    // A posture check (no kind of its own yet: made through the API),
    // found by name.
    let check: serde_json::Value = client()
        .post(
            &["posture-checks"],
            &serde_json::json!({"name": n("live-min-version"), "description": "",
                "checks": {"nb_version_check": {"min_version": "0.25.0"}}}),
        )
        .await
        .unwrap();
    let pc = check["id"].as_str().unwrap().to_string();
    let listed = gw.posture_checks().await.unwrap();
    assert!(
        listed
            .iter()
            .any(|c| c.id == pc && c.name == n("live-min-version")),
        "{listed:?}"
    );

    // Policy towards the resource, behind the posture check; in sync once
    // read back.
    let policy = Policy {
        source_posture_checks: Some(vec![pc.clone()]),
        name: n("live-ssh"),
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
            sources: vec![g.clone()],
            destinations: vec![],
            source_resource: None,
            destination_resource: Some(ResourceRef {
                id: res.clone(),
                kind: "host".into(),
            }),
            authorized_groups: Default::default(),
        }],
    };
    let p = gw
        .create(&Kind::Policy, &Object::Policy(policy.clone()))
        .await
        .unwrap()
        .id;
    let remote = gw.read(&Kind::Policy, &p).await.unwrap().unwrap();
    assert!(
        drift(&Object::Policy(policy.clone()), &remote).is_empty(),
        "{remote:?}"
    );
    // Not owned: the posture check is kept.
    let mut changed = policy.clone();
    changed.rules[0].ports = vec!["2222".into()];
    changed.source_posture_checks = None;
    gw.update(&Kind::Policy, &p, &Object::Policy(changed.clone()))
        .await
        .unwrap();
    let Some(Object::Policy(read)) = gw.read(&Kind::Policy, &p).await.unwrap() else {
        panic!("no policy");
    };
    assert_eq!(read.source_posture_checks, Some(vec![pc.clone()]));
    assert!(drift(&Object::Policy(changed.clone()), &Object::Policy(read)).is_empty());
    // Owned and empty: removed.
    changed.source_posture_checks = Some(vec![]);
    gw.update(&Kind::Policy, &p, &Object::Policy(changed.clone()))
        .await
        .unwrap();
    assert!(
        drift(
            &Object::Policy(changed),
            &gw.read(&Kind::Policy, &p).await.unwrap().unwrap()
        )
        .is_empty()
    );

    // A domain route: its placeholder network never sent back.
    let route = Route {
        description: String::new(),
        network_id: "live-corp".into(),
        enabled: true,
        peer: String::new(),
        peer_groups: vec![g.clone()],
        network: String::new(),
        domains: vec!["corp.example".into()],
        metric: 9999,
        masquerade: true,
        groups: vec![g.clone()],
        access_control_groups: vec![],
        keep_route: true,
        skip_auto_apply: true,
    };
    let r = gw
        .create(&Kind::Route, &Object::Route(route.clone()))
        .await
        .unwrap()
        .id;
    let mut changed = route.clone();
    changed.metric = 100;
    gw.update(&Kind::Route, &r, &Object::Route(changed.clone()))
        .await
        .unwrap();
    assert!(
        drift(
            &Object::Route(changed),
            &gw.read(&Kind::Route, &r).await.unwrap().unwrap()
        )
        .is_empty()
    );

    // Nameserver group.
    let ns = NameserverGroup {
        name: n("live-dns"),
        description: String::new(),
        nameservers: vec![Nameserver {
            ip: "10.77.0.53".into(),
            port: 53,
        }],
        enabled: true,
        groups: vec![g.clone()],
        primary: false,
        domains: vec!["corp.example".into()],
        search_domains_enabled: false,
    };
    let n = gw
        .create(&Kind::NameserverGroup, &Object::NameserverGroup(ns.clone()))
        .await
        .unwrap()
        .id;
    assert!(
        drift(
            &Object::NameserverGroup(ns),
            &gw.read(&Kind::NameserverGroup, &n).await.unwrap().unwrap()
        )
        .is_empty()
    );

    // Account settings and DNS: only the fields set are written.
    let (account, before) = gw.account().await.unwrap();
    let mut desired = AccountSettings {
        lazy_connection_enabled: Some(true),
        ..Default::default()
    };
    if account_drift(&mut desired, &before).is_empty() {
        desired.lazy_connection_enabled = Some(false);
    }
    gw.update_account(&account, &desired).await.unwrap();
    let (_, after) = gw.account().await.unwrap();
    assert_eq!(
        after.lazy_connection_enabled,
        desired.lazy_connection_enabled
    );
    assert_eq!(after.peer_login_expiration, before.peer_login_expiration);
    gw.set_dns_disabled_groups(std::slice::from_ref(&g))
        .await
        .unwrap();
    assert_eq!(
        gw.dns_disabled_groups().await.unwrap(),
        std::slice::from_ref(&g)
    );
    gw.set_dns_disabled_groups(&[]).await.unwrap();

    // Cleanup; a group in use is refused, deleted once released.
    assert!(matches!(
        gw.delete(&Kind::Group, &g).await,
        Err(GatewayError::Refused(_))
    ));
    for (kind, id) in [
        (Kind::Route, &r),
        (Kind::NameserverGroup, &n),
        (Kind::Policy, &p),
        (Kind::SetupKey, &key.id),
        (Kind::Network, &net),
    ] {
        gw.delete(&kind, id).await.unwrap();
    }
    assert!(
        gw.read(&rkind, &res).await.unwrap().is_none(),
        "the network's resources go with it"
    );
    client().delete(&["posture-checks", &pc]).await.unwrap();
    gw.delete(&Kind::Group, &g).await.unwrap();
    assert!(matches!(
        gw.delete(&Kind::Group, &g).await,
        Err(GatewayError::NotFound(_))
    ));
    assert!(matches!(
        gw.delete(&Kind::Route, &r).await,
        Err(GatewayError::NotFound(_))
    ));
}

#[tokio::test]
#[ignore = "needs a NetBird server: task test:live-netbird"]
async fn the_operator_token_can_renew_itself() {
    let gw = gateway();
    let user = gw
        .service_user("weebo-netbird-operator")
        .await
        .unwrap()
        .expect("the bootstrap creates it");
    let tokens = gw.tokens(&user).await.unwrap();
    assert!(
        tokens.iter().any(|t| t.last_used.is_some()),
        "the token in use is stamped"
    );
    let new = gw.create_token(&user, "live-renewal", 30).await.unwrap();
    assert!(new.plain.starts_with("nbp_"));
    gw.delete_token(&user, &new.token.id).await.unwrap();
}
