//! The gateway against a mocked NetBird API: every v0.1 endpoint, with the
//! request and answer shapes observed on netbird-server 0.84.1
//! (`docs/spike.md`). PUT bodies carry back what was read (D9).

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers fail the test on purpose"
)]

use adapters_outbound::NetbirdGateway;
use application::ports::{GatewayError, RemoteGateway};
use domain::model::*;
use netbird_client::Client;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

async fn gateway() -> (MockServer, NetbirdGateway) {
    let server = MockServer::start().await;
    let client = Client::new(&server.uri(), "nbp_test", reqwest::Client::new()).unwrap();
    (server, NetbirdGateway::new(client))
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// The JSON body of the only `method` request received.
async fn sent(server: &MockServer, verb: &str) -> Value {
    let requests: Vec<Request> = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|r| r.method.as_str() == verb)
        .unwrap_or_else(|| panic!("no {verb} request"));
    serde_json::from_slice(&request.body).unwrap()
}

#[tokio::test]
async fn version_is_read_with_the_token() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/instance/version"))
        .and(header("authorization", "Token nbp_test"))
        .respond_with(ok(json!({"management_current_version": "0.84.1", "dashboard_available_version": "2.100.0"})))
        .mount(&server)
        .await;
    assert_eq!(gw.version().await.unwrap(), "0.84.1");
}

#[tokio::test]
async fn errors_map_onto_reasons() {
    let (server, gw) = gateway().await;
    for (status, id) in [
        (401, "a"),
        (409, "b"),
        (422, "c"),
        (429, "d"),
        (503, "e"),
        (500, "f"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/api/routes/{id}")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({"message": "nope", "code": status})),
            )
            .mount(&server)
            .await;
    }
    let kind = Kind::Route;
    assert!(matches!(
        gw.read(&kind, "a").await,
        Err(GatewayError::Rejected(_))
    ));
    assert!(matches!(
        gw.read(&kind, "b").await,
        Err(GatewayError::Conflict(_))
    ));
    assert!(matches!(
        gw.read(&kind, "c").await,
        Err(GatewayError::Refused(_))
    ));
    assert!(matches!(
        gw.read(&kind, "d").await,
        Err(GatewayError::RateLimited(_))
    ));
    assert!(matches!(
        gw.read(&kind, "e").await,
        Err(GatewayError::Unavailable(_))
    ));
    assert!(matches!(
        gw.read(&kind, "f").await,
        Err(GatewayError::Api(_))
    ));
    // 404 on a read: gone.
    assert_eq!(gw.read(&kind, "zzz").await.unwrap(), None);
}

#[tokio::test]
async fn a_group_rename_sends_back_peers_resources_and_unknown_fields() {
    let (server, gw) = gateway().await;
    let read = json!({"id": "g1", "name": "old", "issued": "api", "peers": [{"id": "p1", "name": "laptop"}],
        "peers_count": 1, "resources": [{"id": "r1", "type": "host"}], "resources_count": 1, "future": true});
    Mock::given(method("GET"))
        .and(path("/api/groups/g1"))
        .respond_with(ok(read))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/groups/g1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    assert_eq!(
        gw.read(&Kind::Group, "g1").await.unwrap(),
        Some(Object::Group(Group { name: "old".into() }))
    );
    gw.update(
        &Kind::Group,
        "g1",
        &Object::Group(Group { name: "new".into() }),
    )
    .await
    .unwrap();
    let body = sent(&server, "PUT").await;
    assert_eq!(body["name"], "new");
    assert_eq!(body["peers"], json!(["p1"]));
    assert_eq!(body["resources"], json!([{"id": "r1", "type": "host"}]));
    assert_eq!(body["future"], true);
}

#[tokio::test]
async fn groups_create_list_and_delete() {
    let (server, gw) = gateway().await;
    Mock::given(method("POST"))
        .and(path("/api/groups"))
        .and(body_partial_json(json!({"name": "devs"})))
        .respond_with(ok(
            json!({"id": "g2", "name": "devs", "peers": null, "resources": null}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/groups"))
        .respond_with(ok(
            json!([{"id": "g0", "name": "All", "peers": []}, {"id": "g2", "name": "devs"}]),
        ))
        .mount(&server)
        .await;
    // A missing group answers 400, not 404.
    Mock::given(method("DELETE"))
        .and(path("/api/groups/gone"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"message": "group: gone not found", "code": 400})),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/groups/used"))
        .respond_with(ResponseTemplate::new(400).set_body_json(
            json!({"message": "group has been linked to route: exit-node", "code": 400}),
        ))
        .mount(&server)
        .await;
    let created = gw
        .create(
            &Kind::Group,
            &Object::Group(Group {
                name: "devs".into(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(created.id, "g2");
    assert_eq!(gw.groups().await.unwrap().len(), 2);
    assert!(matches!(
        gw.delete(&Kind::Group, "gone").await,
        Err(GatewayError::NotFound(_))
    ));
    assert!(matches!(
        gw.delete(&Kind::Group, "used").await,
        Err(GatewayError::Refused(_))
    ));
}

fn key() -> SetupKey {
    SetupKey {
        name: "ci".into(),
        key_type: SetupKeyType::Reusable,
        expires_in: Some(0),
        never_expires: true,
        usage_limit: 0,
        ephemeral: true,
        allow_extra_dns_labels: false,
        auto_groups: vec!["g1".into()],
        revoked: false,
        prefix: None,
        state: None,
    }
}

#[tokio::test]
async fn setup_keys_show_their_value_once_and_update_two_fields() {
    let (server, gw) = gateway().await;
    Mock::given(method("POST"))
        .and(path("/api/setup-keys"))
        .and(body_json(json!({"name": "ci", "type": "reusable", "expires_in": 0, "auto_groups": ["g1"],
            "usage_limit": 0, "ephemeral": true, "allow_extra_dns_labels": false})))
        .respond_with(ok(json!({"id": "k1", "name": "ci", "type": "reusable", "key": "C34FD-test-setup-key-value",
            "expires": "0001-01-01T00:00:00Z", "revoked": false, "auto_groups": ["g1"], "usage_limit": 0,
            "ephemeral": true, "allow_extra_dns_labels": false, "valid": true})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/setup-keys/k1"))
        .respond_with(ok(json!({"id": "k1", "name": "ci", "type": "reusable", "key": "C34FD****",
            "expires": "0001-01-01T00:00:00Z", "revoked": false, "auto_groups": ["g1"], "usage_limit": 0,
            "ephemeral": true, "allow_extra_dns_labels": false, "valid": false, "state": "expired"})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/setup-keys/k1"))
        .and(body_json(
            json!({"revoked": true, "auto_groups": ["g1", "g2"]}),
        ))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let created = gw
        .create(&Kind::SetupKey, &Object::SetupKey(key()))
        .await
        .unwrap();
    assert_eq!(
        created.secret.as_deref(),
        Some("C34FD-test-setup-key-value")
    );
    let Some(Object::SetupKey(read)) = gw.read(&Kind::SetupKey, "k1").await.unwrap() else {
        panic!()
    };
    assert!(read.never_expires);
    assert_eq!(read.prefix.as_deref(), Some("C34FD****"));
    assert_eq!(read.state.as_deref(), Some("expired"));
    let mut update = key();
    update.revoked = true;
    update.auto_groups.push("g2".into());
    gw.update(&Kind::SetupKey, "k1", &Object::SetupKey(update))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_key_created_revoked_is_never_left_live() {
    let (server, gw) = gateway().await;
    Mock::given(method("POST"))
        .and(path("/api/setup-keys"))
        .respond_with(ok(json!({"id": "k1", "name": "ci", "type": "reusable", "key": "C34FD-value",
            "expires": "0001-01-01T00:00:00Z", "revoked": false, "auto_groups": ["g1"], "usage_limit": 0,
            "ephemeral": true, "allow_extra_dns_labels": false})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/setup-keys/k1"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let delete = Mock::given(method("DELETE"))
        .and(path("/api/setup-keys/k1"))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let revoked = Object::SetupKey(SetupKey {
        revoked: true,
        ..key()
    });
    // The revoke fails: the key is deleted, the error returned.
    assert!(gw.create(&Kind::SetupKey, &revoked).await.is_err());
    drop(delete);
    // The delete fails too: the key is returned, for the reconcile to
    // record and revoke.
    Mock::given(method("DELETE"))
        .and(path("/api/setup-keys/k1"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let created = gw.create(&Kind::SetupKey, &revoked).await.unwrap();
    assert_eq!(created.id, "k1");
}

#[tokio::test]
async fn policies_send_rules_with_group_ids_and_keep_rule_ids() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/policies/p1"))
        .respond_with(ok(json!({"id": "p1", "name": "ssh", "description": "", "enabled": true,
            "source_posture_checks": ["pc1"],
            "rules": [{"id": "p1", "name": "ssh", "description": "", "enabled": true, "action": "accept",
                "bidirectional": false, "protocol": "tcp", "ports": ["22"],
                "sources": [{"id": "g1", "name": "devs", "peers_count": 1}],
                "destinations": null, "destinationResource": {"id": "r1", "type": "host"}}]})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/policies/p1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let Some(Object::Policy(mut policy)) = gw.read(&Kind::Policy, "p1").await.unwrap() else {
        panic!()
    };
    assert_eq!(policy.rules[0].sources, ["g1"]);
    assert_eq!(
        policy.rules[0].destination_resource.as_ref().unwrap().id,
        "r1"
    );
    assert_eq!(policy.source_posture_checks, Some(vec!["pc1".into()]));
    policy.rules[0].ports = vec!["2222".into()];
    policy.source_posture_checks = None;
    gw.update(&Kind::Policy, "p1", &Object::Policy(policy))
        .await
        .unwrap();
    let body = sent(&server, "PUT").await;
    assert_eq!(body["rules"][0]["id"], "p1");
    assert_eq!(body["rules"][0]["ports"], json!(["2222"]));
    assert_eq!(body["rules"][0]["sources"], json!(["g1"]));
    assert_eq!(
        body["rules"][0]["destinationResource"],
        json!({"id": "r1", "type": "host"})
    );
    // `sourcePostureChecks` unset: kept as read.
    assert_eq!(body["source_posture_checks"], json!(["pc1"]));
}

#[tokio::test]
async fn posture_checks_are_listed_by_name_and_written_when_owned() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/posture-checks"))
        .respond_with(ok(
            json!([{"id": "pc1", "name": "min-version", "description": "",
            "checks": {"nb_version_check": {"min_version": "0.25.0"}}}]),
        ))
        .mount(&server)
        .await;
    let listed = gw.posture_checks().await.unwrap();
    assert_eq!(
        (listed[0].id.as_str(), listed[0].name.as_str()),
        ("pc1", "min-version")
    );

    Mock::given(method("POST"))
        .and(path("/api/policies"))
        .and(body_partial_json(json!({"source_posture_checks": ["pc1"]})))
        .respond_with(ok(json!({"id": "p1"})))
        .expect(1)
        .mount(&server)
        .await;
    let policy = Policy {
        name: "ops".into(),
        description: String::new(),
        enabled: true,
        rules: vec![],
        source_posture_checks: Some(vec!["pc1".into()]),
    };
    gw.create(&Kind::Policy, &Object::Policy(policy.clone()))
        .await
        .unwrap();

    // Owned and empty: NetBird's list replaced by none.
    Mock::given(method("GET"))
        .and(path("/api/policies/p1"))
        .respond_with(ok(
            json!({"id": "p1", "name": "ops", "description": "", "enabled": true,
            "source_posture_checks": ["pc1"], "rules": []}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/policies/p1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let none = Policy {
        source_posture_checks: Some(vec![]),
        ..policy
    };
    gw.update(&Kind::Policy, "p1", &Object::Policy(none))
        .await
        .unwrap();
    assert_eq!(
        sent(&server, "PUT").await["source_posture_checks"],
        json!([])
    );
}

#[tokio::test]
async fn policies_are_listed_by_name() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/policies"))
        .respond_with(ok(json!([
            {"id": "p1", "name": "ops", "enabled": true, "rules": []},
            {"id": "p2", "name": "ops", "enabled": false, "rules": []},
        ])))
        .mount(&server)
        .await;
    let named = gw.named(&Kind::Policy).await.unwrap();
    let ids: Vec<(&str, &str)> = named
        .iter()
        .map(|n| (n.id.as_str(), n.name.as_str()))
        .collect();
    assert_eq!(ids, [("p1", "ops"), ("p2", "ops")]);
}

#[tokio::test]
async fn a_domain_route_never_sends_its_placeholder_network() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/routes/r1"))
        .respond_with(ok(json!({"id": "r1", "description": "", "network_id": "corp", "enabled": true,
            "peer_groups": ["g1"], "network": "192.0.2.0/32", "network_type": "Domain", "domains": ["corp.example"],
            "metric": 9999, "masquerade": true, "groups": ["g2"], "keep_route": true, "skip_auto_apply": true})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/routes/r1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let Some(Object::Route(mut route)) = gw.read(&Kind::Route, "r1").await.unwrap() else {
        panic!()
    };
    route.metric = 100;
    route.network.clear();
    gw.update(&Kind::Route, "r1", &Object::Route(route))
        .await
        .unwrap();
    let body = sent(&server, "PUT").await;
    assert!(body.get("network").is_none(), "{body}");
    assert_eq!(body["skip_auto_apply"], true);
    assert_eq!(body["network_type"], "Domain");
}

#[tokio::test]
async fn nameserver_groups_live_under_dns() {
    let (server, gw) = gateway().await;
    Mock::given(method("POST"))
        .and(path("/api/dns/nameservers"))
        .and(body_partial_json(json!({"name": "blocky", "nameservers": [{"ip": "10.0.0.53", "ns_type": "udp", "port": 53}],
            "groups": ["g1"], "primary": true, "domains": [], "search_domains_enabled": false})))
        .respond_with(ok(json!({"id": "ns1"})))
        .mount(&server)
        .await;
    let group = NameserverGroup {
        name: "blocky".into(),
        description: String::new(),
        nameservers: vec![Nameserver {
            ip: "10.0.0.53".into(),
            port: 53,
        }],
        enabled: true,
        groups: vec!["g1".into()],
        primary: true,
        domains: vec![],
        search_domains_enabled: false,
    };
    assert_eq!(
        gw.create(&Kind::NameserverGroup, &Object::NameserverGroup(group))
            .await
            .unwrap()
            .id,
        "ns1"
    );
}

#[tokio::test]
async fn network_parts_live_under_their_network() {
    let (server, gw) = gateway().await;
    Mock::given(method("POST"))
        .and(path("/api/networks/n1/resources"))
        .and(body_partial_json(
            json!({"name": "nas", "address": "192.168.1.10", "groups": ["g1"], "enabled": true}),
        ))
        .respond_with(ok(json!({"id": "res1"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/networks/n1/routers"))
        .and(body_json(
            json!({"peer_groups": ["g2"], "metric": 9999, "masquerade": true, "enabled": true}),
        ))
        .respond_with(ok(json!({"id": "ro1"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/networks/n1/resources/res1"))
        .respond_with(ok(
            json!({"id": "res1", "name": "nas", "description": "", "address": "192.168.1.10/32",
            "type": "host", "enabled": true, "groups": [{"id": "g1", "name": "lan"}]}),
        ))
        .mount(&server)
        .await;
    let resource = NetworkResource {
        name: "nas".into(),
        description: String::new(),
        address: "192.168.1.10".into(),
        enabled: true,
        groups: vec!["g1".into()],
    };
    let kind = Kind::NetworkResource {
        network: "n1".into(),
    };
    assert_eq!(
        gw.create(&kind, &Object::NetworkResource(resource))
            .await
            .unwrap()
            .id,
        "res1"
    );
    let Some(Object::NetworkResource(read)) = gw.read(&kind, "res1").await.unwrap() else {
        panic!()
    };
    assert_eq!(read.groups, ["g1"]);
    let router = NetworkRouter {
        peer: String::new(),
        peer_groups: vec!["g2".into()],
        metric: 9999,
        masquerade: true,
        enabled: true,
    };
    let kind = Kind::NetworkRouter {
        network: "n1".into(),
    };
    assert_eq!(
        gw.create(&kind, &Object::NetworkRouter(router))
            .await
            .unwrap()
            .id,
        "ro1"
    );
}

#[tokio::test]
async fn an_identity_provider_secret_is_write_only() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/identity-providers/i1"))
        .respond_with(ok(json!({"id": "i1", "type": "oidc", "name": "sso", "issuer": "https://sso.example.com", "client_id": "c"})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/identity-providers/i1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let Some(Object::IdentityProvider(idp)) = gw.read(&Kind::IdentityProvider, "i1").await.unwrap()
    else {
        panic!()
    };
    assert_eq!(idp.client_secret, None);
    gw.update(
        &Kind::IdentityProvider,
        "i1",
        &Object::IdentityProvider(idp),
    )
    .await
    .unwrap();
    assert!(sent(&server, "PUT").await.get("client_secret").is_none());
}

#[tokio::test]
async fn account_settings_send_back_every_other_setting() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/accounts"))
        .respond_with(ok(
            json!([{"id": "a1", "settings": {"peer_login_expiration_enabled": true,
            "peer_login_expiration": 86400, "lazy_connection_enabled": true, "extra": {"x": 1}},
            "onboarding": {"onboarding_flow_pending": false}, "domain": "netbird.selfhosted"}]),
        ))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/accounts/a1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let (id, settings) = gw.account().await.unwrap();
    assert_eq!(settings.lazy_connection_enabled, Some(true));
    let desired = AccountSettings {
        dns_domain: Some("vpn.example".into()),
        ..Default::default()
    };
    gw.update_account(&id, &desired).await.unwrap();
    let body = sent(&server, "PUT").await;
    assert_eq!(body["settings"]["dns_domain"], "vpn.example");
    assert_eq!(body["settings"]["lazy_connection_enabled"], true);
    assert_eq!(body["settings"]["extra"], json!({"x": 1}));
    assert_eq!(
        body["onboarding"],
        json!({"onboarding_flow_pending": false})
    );
}

#[tokio::test]
async fn dns_settings_keep_their_other_fields() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/dns/settings"))
        .respond_with(ok(
            json!({"disabled_management_groups": ["g1"], "other": 1}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/dns/settings"))
        .and(body_json(
            json!({"disabled_management_groups": ["g2"], "other": 1}),
        ))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(gw.dns_disabled_groups().await.unwrap(), ["g1"]);
    gw.set_dns_disabled_groups(&["g2".into()]).await.unwrap();
}

#[tokio::test]
async fn the_operator_finds_itself_and_renews_its_token() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/users"))
        .respond_with(ok(
            json!([{"id": "u0", "name": "Admin", "is_service_user": false},
            {"id": "u1", "name": "weebo-netbird-operator", "is_service_user": true}]),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/users/u1/tokens"))
        .respond_with(ok(json!([{"id": "t1", "name": "weebo-netbird-operator", "expiration_date": "2027-12-01T00:00:00Z",
            "created_by": "u0", "created_at": "2026-12-01T00:00:00Z", "last_used": "2026-12-04T10:00:00Z"},
            {"id": "t0", "name": "odd", "expiration_date": "next year", "created_by": "u0", "created_at": "2026-12-01T00:00:00Z"}])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/users/u1/tokens"))
        .and(body_json(json!({"name": "weebo-netbird-operator", "expires_in": 365})))
        .respond_with(ok(json!({"plain_token": "nbp_new", "personal_access_token": {"id": "t2", "name": "weebo-netbird-operator",
            "expiration_date": "2027-12-04T00:00:00Z"}})))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/users/u1/tokens/t1"))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let user = gw
        .service_user("weebo-netbird-operator")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user, "u1");
    let tokens = gw.tokens(&user).await.unwrap();
    assert!(tokens[0].last_used.is_some() && tokens[0].expires_at.is_some_and(|at| at > 0));
    // A date that doesn't parse is unknown, never "expired at 0".
    assert_eq!(tokens[1].expires_at, None);
    let new = gw
        .create_token(&user, "weebo-netbird-operator", 365)
        .await
        .unwrap();
    assert_eq!(
        (new.token.id.as_str(), new.plain.as_str()),
        ("t2", "nbp_new")
    );
    gw.delete_token(&user, "t1").await.unwrap();
}

#[tokio::test]
async fn a_networks_parts_are_listed_by_id() {
    let (server, gw) = gateway().await;
    Mock::given(method("GET"))
        .and(path("/api/networks/n1/routers"))
        .respond_with(ok(json!([
            {"id": "r1", "peer_groups": ["g1"], "metric": 9999, "masquerade": true, "enabled": true},
            {"id": "r2", "peer": "p1", "metric": 100, "masquerade": false, "enabled": true},
        ])))
        .mount(&server)
        .await;
    let kind = Kind::NetworkRouter {
        network: "n1".into(),
    };
    assert_eq!(gw.ids(&kind).await.unwrap(), ["r1", "r2"]);
}

/// What 0.84.1 answers when a resource a policy names is deleted: `200 {}`,
/// and the rule keeps naming the gone id (docs/spike.md). The reconcile
/// reads the policies first and refuses (`ResourceInUse`).
#[tokio::test]
async fn a_used_resource_is_deleted_and_the_policy_keeps_naming_it() {
    let (server, gw) = gateway().await;
    Mock::given(method("DELETE"))
        .and(path("/api/networks/n1/resources/res1"))
        .respond_with(ok(json!({})))
        .mount(&server)
        .await;
    let policy = json!({"id": "p1", "name": "print", "description": "", "enabled": true,
        "source_posture_checks": null, "rules": [{"id": "p1", "name": "r", "description": "",
        "enabled": true, "action": "accept", "bidirectional": false, "protocol": "all",
        "sources": [{"id": "g1", "name": "src", "peers_count": 0, "resources_count": 0}],
        "destinations": null, "destinationResource": {"id": "res1", "type": "host"}}]});
    Mock::given(method("GET"))
        .and(path("/api/policies"))
        .respond_with(ok(json!([policy])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/policies/p1"))
        .respond_with(ok(policy))
        .mount(&server)
        .await;
    let kind = Kind::NetworkResource {
        network: "n1".into(),
    };
    gw.delete(&kind, "res1").await.unwrap();
    assert_eq!(gw.ids(&Kind::Policy).await.unwrap(), ["p1"]);
    let Some(Object::Policy(read)) = gw.read(&Kind::Policy, "p1").await.unwrap() else {
        panic!("a policy");
    };
    assert_eq!(
        read.rules[0].destination_resource,
        Some(ResourceRef {
            id: "res1".into(),
            kind: "host".into()
        })
    );
}
