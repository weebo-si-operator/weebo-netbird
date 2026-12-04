//! [`MeteredGateway`] over the real gateway, against a mocked NetBird: a
//! `429` (no `Retry-After`, as NetBird sends it) is retried after a pause,
//! a lost answer never is, and the in-flight limit holds.

#![expect(clippy::unwrap_used, reason = "test helpers fail the test on purpose")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use adapters_outbound::metered::Limiter;
use adapters_outbound::{MeteredGateway, NetbirdGateway};
use application::ports::{GatewayError, RemoteGateway};
use domain::model::{Group, Kind, Object};
use netbird_client::Client;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn metered(max_inflight: usize) -> (MockServer, MeteredGateway) {
    let server = MockServer::start().await;
    let client = Client::new(&server.uri(), "nbp_test", reqwest::Client::new()).unwrap();
    let gateway = MeteredGateway::new(
        Arc::new(NetbirdGateway::new(client)),
        Arc::new(Limiter::new(max_inflight)),
    );
    (server, gateway)
}

#[tokio::test]
async fn a_rate_limited_call_is_retried_after_a_pause() {
    let (server, gw) = metered(8).await;
    Mock::given(method("POST"))
        .and(path("/api/groups"))
        .respond_with(ResponseTemplate::new(429).set_body_string("too many requests"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/groups"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "g1", "name": "ops"})))
        .mount(&server)
        .await;
    let started = Instant::now();
    let created = gw
        .create(&Kind::Group, &Object::Group(Group { name: "ops".into() }))
        .await
        .unwrap();
    assert_eq!(created.id, "g1");
    assert!(started.elapsed() >= Duration::from_secs(1), "paused first");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_lost_answer_is_not_retried() {
    let (server, gw) = metered(8).await;
    Mock::given(method("POST"))
        .and(path("/api/groups"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let err = gw
        .create(&Kind::Group, &Object::Group(Group { name: "ops".into() }))
        .await
        .unwrap_err();
    assert!(matches!(err, GatewayError::Unavailable(_)), "{err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn calls_wait_for_a_free_slot() {
    let (server, gw) = metered(1).await;
    Mock::given(method("GET"))
        .and(path("/api/peers"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([]))
                .set_delay(Duration::from_millis(300)),
        )
        .mount(&server)
        .await;
    let started = Instant::now();
    let (a, b) = tokio::join!(gw.peers(), gw.peers());
    a.unwrap();
    b.unwrap();
    // One at a time: twice the answer's delay.
    assert!(started.elapsed() >= Duration::from_millis(600));
}
