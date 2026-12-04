//! Contract test of the bare client against a scripted NetBird (wiremock):
//! the unauthenticated bootstrap calls, and how each kind of failed
//! answer reads.

#![expect(clippy::unwrap_used, reason = "test helpers fail the test on purpose")]

use netbird_client::{Client, Error, models};
use wiremock::matchers::{body_partial_json, header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(url: &str) -> Client {
    Client::new(url, "nbp_token", Client::http_client(None, false).unwrap()).unwrap()
}

#[tokio::test]
async fn the_bootstrap_calls_send_no_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/instance"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"setup_required": true})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/setup"))
        .and(body_partial_json(
            serde_json::json!({"email": "admin@example.com", "create_pat": true}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "user_id": "u1", "email": "admin@example.com", "personal_access_token": "nbp_owner"
        })))
        .mount(&server)
        .await;
    let c = client(&server.uri());
    assert!(c.instance_status().await.unwrap().setup_required);
    let created = c
        .setup(&models::SetupRequest {
            email: "admin@example.com".into(),
            password: "password".into(),
            name: "Admin".into(),
            create_pat: true,
            pat_expire_in: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(created.personal_access_token.as_deref(), Some("nbp_owner"));
    for request in server.received_requests().await.unwrap() {
        assert!(
            !request.headers.contains_key("authorization"),
            "{} sent a token",
            request.url
        );
    }
}

#[tokio::test]
async fn failed_answers_say_what_failed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/instance/version"))
        .and(header("Authorization", "Token nbp_token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/setup"))
        .and(header_exists("content-type"))
        .respond_with(ResponseTemplate::new(412).set_body_string("setup already done"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/instance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let c = client(&server.uri());

    let decode = c.version().await.unwrap_err();
    assert!(matches!(decode, Error::Decode(_)), "{decode:?}");
    assert_eq!(decode.status(), None);
    assert!(decode.to_string().starts_with("unexpected answer: "));
    assert!(matches!(c.instance_status().await, Err(Error::Decode(_))));

    let request = models::SetupRequest {
        email: "a@example.com".into(),
        password: "p".into(),
        name: "A".into(),
        create_pat: false,
        pat_expire_in: None,
    };
    let refused = c.setup(&request).await.unwrap_err();
    assert_eq!(refused.status(), Some(412));
    assert_eq!(refused.to_string(), "412: setup already done");

    // Nothing listens there: no answer at all.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let gone = client(&format!("http://127.0.0.1:{port}"));
    let transport = gone.delete(&["groups", "g"]).await.unwrap_err();
    assert!(matches!(transport, Error::Transport(_)), "{transport:?}");
    assert_eq!(transport.status(), None);
    assert!(!transport.to_string().is_empty());
}
