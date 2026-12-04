//! A `NetbirdInstance` (or `NetbirdLocalInstance`) has no remote object:
//! reconciling it checks the server answers with the token, in a version
//! this release supports (D13), then renews the token before it expires
//! (D11). Every CR bound to it waits for its `Ready`.

use api::common::{SecretKeyRef, TokenRotation};
use api::status::TokenStatus;
use domain::error::ReasonCode;
use domain::token::{self, Due};
use domain::{Failure, version};

use crate::ports::{ClusterReader, RemoteGateway, Token};
use crate::use_cases::Outcome;

/// The name of the tokens the operator creates.
pub const TOKEN_NAME: &str = "weebo-netbird-operator";

/// What the instance reconcile works on.
pub struct InstanceToken<'a> {
    pub rotation: &'a TokenRotation,
    /// Where the token lives (resolved in the instance's namespace for a
    /// local one).
    pub secret: &'a SecretKeyRef,
    /// The token recorded at the last reconcile.
    pub recorded: Option<&'a TokenStatus>,
}

pub async fn reconcile_instance(
    gateway: &dyn RemoteGateway,
    cluster: &dyn ClusterReader,
    token: &InstanceToken<'_>,
    now: i64,
) -> Outcome {
    let version = match gateway.version().await {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e),
    };
    if let Err(why) = version::check(&version) {
        return Outcome::failed(Failure::new(ReasonCode::UnsupportedNetbirdVersion, why))
            .field("version", version);
    }
    let ready =
        Outcome::synced(None, format!("NetBird {version} answers")).field("version", version);
    if !token.rotation.enabled {
        return match token.recorded.and_then(|t| expires_at(&t.expires_at)) {
            Some(at) if token::expiring_soon(at, now) => ready.advisory(
                ReasonCode::TokenExpiringSoon,
                "the token expires within 14 days and tokenRotation is disabled",
            ),
            _ => ready,
        };
    }
    rotate(gateway, cluster, token, now, ready).await
}

/// D11: the token in use is found among the service user's (the one
/// recorded, else the one this very request stamped last), renewed inside
/// `renewBefore`: created, written to the Secret, the old one deleted.
async fn rotate(
    gateway: &dyn RemoteGateway,
    cluster: &dyn ClusterReader,
    token: &InstanceToken<'_>,
    now: i64,
    ready: Outcome,
) -> Outcome {
    let user_name = &token.rotation.service_user;
    let renew_before = match token::parse_duration(&token.rotation.renew_before) {
        Ok(s) => s,
        Err(why) => return Outcome::failed(Failure::new(ReasonCode::InvalidSpec, why)),
    };
    let user = match gateway.service_user(user_name).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return note(
                ready,
                format!("no service user {user_name:?}: the token isn't renewed"),
            );
        }
        Err(e) => return Outcome::failed(e),
    };
    let tokens = match gateway.tokens(&user).await {
        Ok(t) => t,
        Err(e) => return Outcome::failed(e),
    };
    let current = token
        .recorded
        .and_then(|r| tokens.iter().find(|t| t.id == r.id))
        .or_else(|| {
            tokens
                .iter()
                .filter(|t| t.last_used.is_some())
                .max_by_key(|t| t.last_used)
        });
    let Some(current) = current else {
        return note(
            ready,
            format!("the token in use isn't one of {user_name:?}'s: it isn't renewed"),
        );
    };
    if token::due(current.expires_at, now, renew_before) == Due::Fine {
        return ready.field("token", status_of(current));
    }
    let failed = |ready: Outcome, why: String| {
        let ready = note(ready, format!("renewing the token failed: {why}"))
            .field("token", status_of(current));
        if token::expiring_soon(current.expires_at, now) {
            ready.advisory(
                ReasonCode::TokenExpiringSoon,
                format!("the token expires soon and its renewal failed: {why}"),
            )
        } else {
            ready
        }
    };
    let new = match gateway
        .create_token(&user, TOKEN_NAME, token::LIFETIME_DAYS)
        .await
    {
        Ok(new) => new,
        Err(e) => return failed(ready, e.to_string()),
    };
    if let Err(e) = cluster.write_secret_value(token.secret, &new.plain).await {
        // Unused: don't leave it behind. Best effort, the next renewal
        // tries again.
        let _ignored = gateway.delete_token(&user, &new.token.id).await;
        return failed(ready, e.to_string());
    }
    let mut renewed = ready.field("token", status_of(&new.token)).event(
        ReasonCode::TokenRotated,
        format!("token renewed, expires {}", rfc3339(new.token.expires_at)),
    );
    if let Err(e) = gateway.delete_token(&user, &current.id).await {
        renewed = note(
            renewed,
            format!("the previous token {} couldn't be deleted: {e}", current.id),
        );
    }
    renewed
}

/// Appends `why` to a `Ready: True` message.
fn note(mut outcome: Outcome, why: String) -> Outcome {
    if let Ok(message) = &mut outcome.ready {
        message.push_str("; ");
        message.push_str(&why);
    }
    outcome
}

fn status_of(token: &Token) -> serde_json::Value {
    serde_json::to_value(TokenStatus {
        id: token.id.clone(),
        expires_at: rfc3339(token.expires_at),
    })
    .unwrap_or_default()
}

pub fn rfc3339(unix: i64) -> String {
    jiff::Timestamp::from_second(unix)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn expires_at(value: &str) -> Option<i64> {
    value.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::GatewayError;
    use crate::test_support::{FakeCluster, FakeGateway};

    const DAY: i64 = 86400;
    const NOW: i64 = 1_800_000_000;

    fn secret() -> SecretKeyRef {
        SecretKeyRef {
            namespace: "vpn".into(),
            name: "netbird-operator-token".into(),
            key: "token".into(),
        }
    }

    async fn run(
        gateway: &FakeGateway,
        cluster: &FakeCluster,
        rotation: &TokenRotation,
        recorded: Option<&TokenStatus>,
    ) -> Outcome {
        let secret = secret();
        let token = InstanceToken {
            rotation,
            secret: &secret,
            recorded,
        };
        reconcile_instance(gateway, cluster, &token, NOW).await
    }

    #[tokio::test]
    async fn a_supported_server_is_ready() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 300 * DAY, Some(NOW));
        let outcome = run(
            &gateway,
            &FakeCluster::default(),
            &TokenRotation::default(),
            None,
        )
        .await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert_eq!(outcome.status["version"], "0.84.1");
        assert_eq!(outcome.status["token"]["id"], "t1");
        assert!(gateway.token_ids().contains(&"t1".to_string()));
    }

    #[tokio::test]
    async fn an_unsupported_version_blocks() {
        let gateway = FakeGateway::default();
        gateway.set_version("0.85.0");
        let outcome = run(
            &gateway,
            &FakeCluster::default(),
            &TokenRotation::default(),
            None,
        )
        .await;
        assert_eq!(outcome.reason(), ReasonCode::UnsupportedNetbirdVersion);
        gateway.fail_with(Some(GatewayError::Rejected("401".into())));
        let outcome = run(
            &gateway,
            &FakeCluster::default(),
            &TokenRotation::default(),
            None,
        )
        .await;
        assert_eq!(outcome.reason(), ReasonCode::TokenRejected);
    }

    #[tokio::test]
    async fn the_token_is_renewed_inside_the_window() {
        let gateway = FakeGateway::default();
        // Another token of the service user, stamped earlier: not ours.
        gateway.seed_token("other", NOW + 300 * DAY, Some(NOW - DAY));
        gateway.seed_token("t1", NOW + 20 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let new_id = outcome.status["token"]["id"].as_str().unwrap().to_string();
        assert_ne!(new_id, "t1");
        assert_eq!(outcome.events[0].0, ReasonCode::TokenRotated);
        assert_eq!(
            cluster
                .secret("vpn/netbird-operator-token/token")
                .as_deref(),
            Some(format!("nbp_{new_id}").as_str())
        );
        let mut left = gateway.token_ids();
        left.sort();
        assert_eq!(left, [new_id, "other".to_string()]);
    }

    #[tokio::test]
    async fn a_failed_renewal_warns_close_to_the_expiry() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 10 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        cluster.fail_writes(true);
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert_eq!(outcome.advisories[0].reason, ReasonCode::TokenExpiringSoon);
        // The token created for nothing is deleted again.
        assert_eq!(gateway.token_ids(), ["t1"]);
    }

    #[tokio::test]
    async fn disabled_rotation_only_warns() {
        let gateway = FakeGateway::default();
        let rotation = TokenRotation {
            enabled: false,
            ..TokenRotation::default()
        };
        let recorded = TokenStatus {
            id: "t1".into(),
            expires_at: rfc3339(NOW + 3 * DAY),
        };
        let outcome = run(
            &gateway,
            &FakeCluster::default(),
            &rotation,
            Some(&recorded),
        )
        .await;
        assert_eq!(outcome.advisories[0].reason, ReasonCode::TokenExpiringSoon);
    }
}
