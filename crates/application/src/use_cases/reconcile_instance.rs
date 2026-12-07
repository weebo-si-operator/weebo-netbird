//! A `NetbirdInstance` (or `NetbirdLocalInstance`) has no remote object:
//! reconciling it checks the server answers with the token, in a version
//! this release supports (D13), then renews the token before it expires
//! (D11). Every CR bound to it waits for its `Ready`.

use api::common::{SecretKeyRef, TokenRotation};
use api::status::TokenStatus;
use domain::error::ReasonCode;
use domain::token::{self, Due};
use domain::{Failure, validate, version};

use crate::ports::{ClusterReader, RemoteGateway, Token};
use crate::use_cases::Outcome;

/// The name of the tokens the operator creates.
pub const TOKEN_NAME: &str = "weebo-netbird-operator";

/// Two tokens of the service user last used within this many seconds of
/// each other can't be told apart by `last_used`.
const SAME_MOMENT_SECS: i64 = 60;
/// The operator's token was stamped by this very reconcile: a latest use
/// further than this from now (clock skew included) is someone else's.
const JUST_USED_SECS: u64 = 600;

/// What the instance reconcile works on.
pub struct InstanceToken<'a> {
    /// The instance's `url` and `tls.insecureSkipVerify`.
    pub url: &'a str,
    pub insecure_skip_verify: bool,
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
    let mut ready =
        Outcome::synced(None, format!("NetBird {version} answers")).field("version", version);
    if let Some(why) = validate::insecure_connection(token.url, token.insecure_skip_verify) {
        ready = ready.advisory(ReasonCode::InsecureConnection, why);
    }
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
/// recorded, else the only one this very request stamped last), renewed
/// inside `renewBefore`: created, written to the Secret, read back, the
/// old one deleted. Whatever can't be told for sure (which token is ours,
/// when it expires, whether the Secret keeps the new value) stops the
/// renewal before anything is deleted.
async fn rotate(
    gateway: &dyn RemoteGateway,
    cluster: &dyn ClusterReader,
    token: &InstanceToken<'_>,
    now: i64,
    ready: Outcome,
) -> Outcome {
    let user_name = &token.rotation.service_user;
    let renew_before = match token::parse_duration(&token.rotation.renew_before) {
        Ok(s) if s > token::MAX_RENEW_BEFORE_SECS => {
            return Outcome::failed(Failure::new(
                ReasonCode::InvalidSpec,
                format!(
                    "tokenRotation.renewBefore {:?} is longer than {}h: every new {}-day token would be renewed at once",
                    token.rotation.renew_before,
                    token::MAX_RENEW_BEFORE_SECS / 3600,
                    token::LIFETIME_DAYS
                ),
            ));
        }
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
    let current = match current_token(&tokens, token.recorded, now) {
        Ok(current) => current,
        Err(why) => {
            let why = format!("{user_name:?}: {why}; the token isn't renewed");
            return note(ready, why.clone()).advisory(ReasonCode::TokenRotationRefused, why);
        }
    };
    let Some(expires) = current.expires_at else {
        let why = format!(
            "NetBird reports no readable expiry for the token {}: it isn't renewed",
            current.id
        );
        return note(ready, why.clone())
            .field("token", status_of(current))
            .advisory(ReasonCode::TokenRotationRefused, why);
    };
    if token::due(expires, now, renew_before) == Due::Fine {
        return ready.field("token", status_of(current));
    }
    let failed = |ready: Outcome, why: String| {
        let ready = note(ready, format!("renewing the token failed: {why}"))
            .field("token", status_of(current));
        if token::expiring_soon(expires, now) {
            ready.advisory(
                ReasonCode::TokenExpiringSoon,
                format!("the token expires soon and its renewal failed: {why}"),
            )
        } else {
            ready
        }
    };
    let refused = |ready: Outcome, why: String| {
        failed(ready, why.clone()).advisory(ReasonCode::TokenRotationRefused, why)
    };
    // A GitOps controller would put the old value back once the old token
    // is gone: the instance locked out for good.
    match cluster.secret_manager(token.secret).await {
        Ok(None) => {}
        Ok(Some(manager)) => {
            return refused(
                ready,
                format!(
                    "the token Secret is managed by {manager}: renew the token there, or set tokenRotation.enabled=false"
                ),
            );
        }
        Err(e) => return failed(ready, e.to_string()),
    }
    let new = match gateway
        .create_token(&user, TOKEN_NAME, token::LIFETIME_DAYS)
        .await
    {
        Ok(new) => new,
        Err(e) => return failed(ready, e.to_string()),
    };
    if let Err(e) = cluster.write_secret_value(token.secret, &new.plain).await {
        // The write may have applied with its answer lost: only a Secret
        // read back without the new token proves it unused.
        match cluster.secret_value(token.secret).await {
            Ok(Some(value)) if value == new.plain => {}
            Ok(_) => {
                // Unused: don't leave it behind. Best effort, the next
                // renewal tries again.
                let _ignored = gateway.delete_token(&user, &new.token.id).await;
                return failed(ready, e.to_string());
            }
            Err(read) => {
                return failed(
                    ready,
                    format!(
                        "{e}; the Secret couldn't be read back ({read}): the new token {} is kept",
                        new.token.id
                    ),
                );
            }
        }
    }
    let renewed = |ready: Outcome| {
        ready.field("token", status_of(&new.token)).event(
            ReasonCode::TokenRotated,
            format!(
                "token renewed, expires {}",
                new.token.expires_at.map(rfc3339).unwrap_or_default()
            ),
        )
    };
    match cluster.secret_value(token.secret).await {
        Ok(Some(value)) if value == new.plain => {}
        Ok(_) => {
            // Something put another value back: the old token is still the
            // one in use, the new one is dropped.
            let _ignored = gateway.delete_token(&user, &new.token.id).await;
            return refused(
                ready,
                "the token Secret didn't keep the new token (another controller writes it?)".into(),
            );
        }
        Err(e) => {
            // Which one the Secret holds is unknown: both stay valid.
            return note(
                renewed(ready),
                format!(
                    "the Secret couldn't be read back ({e}): the previous token {} is kept",
                    current.id
                ),
            );
        }
    }
    let renewed = renewed(ready);
    match gateway.delete_token(&user, &current.id).await {
        Ok(()) => renewed,
        Err(e) => note(
            renewed,
            format!("the previous token {} couldn't be deleted: {e}", current.id),
        ),
    }
}

/// The operator's token among the service user's: the recorded one, else
/// the one the requests of this very reconcile stamped last — only when no
/// other was used at the same moment (a service user shared with another
/// cluster or a CI): renewing and deleting someone else's token would lock
/// both out.
fn current_token<'t>(
    tokens: &'t [Token],
    recorded: Option<&TokenStatus>,
    now: i64,
) -> Result<&'t Token, String> {
    if let Some(t) = recorded.and_then(|r| tokens.iter().find(|t| t.id == r.id)) {
        return Ok(t);
    }
    let mut used: Vec<(&Token, i64)> = tokens
        .iter()
        .filter_map(|t| t.last_used.map(|at| (t, at)))
        .collect();
    used.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
    match used.as_slice() {
        [] => Err("none of its tokens was ever used: the one in use isn't one of them".into()),
        [(latest, at), ..] if now.abs_diff(*at) > JUST_USED_SECS => Err(format!(
            "its latest used token {} wasn't used by this reconcile: the one in use isn't one of them",
            latest.id
        )),
        [(only, _)] => Ok(only),
        [(latest, a), (_, b), ..] if a.saturating_sub(*b) > SAME_MOMENT_SECS => Ok(latest),
        [(a, _), (b, _), ..] => Err(format!(
            "its tokens {} and {} were used within a minute of each other: the operator's can't be told apart (give the operator a service user of its own)",
            a.id, b.id
        )),
    }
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
        expires_at: token.expires_at.map(rfc3339).unwrap_or_default(),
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
            url: "https://netbird.example.com",
            insecure_skip_verify: false,
            rotation,
            secret: &secret,
            recorded,
        };
        reconcile_instance(gateway, cluster, &token, NOW).await
    }

    fn reasons(outcome: &Outcome) -> Vec<ReasonCode> {
        outcome.advisories.iter().map(|a| a.reason).collect()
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
    async fn a_write_whose_answer_was_lost_keeps_the_new_token() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 20 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        cluster.lose_write_answers(true);
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        let new_id = outcome.status["token"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            gateway.token_ids(),
            std::slice::from_ref(&new_id),
            "old one deleted"
        );
        assert_eq!(
            cluster
                .secret("vpn/netbird-operator-token/token")
                .as_deref(),
            Some(format!("nbp_{new_id}").as_str())
        );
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

    #[tokio::test]
    async fn a_token_used_long_ago_is_never_taken_for_ours() {
        // The PAT in the Secret belongs to another user: the service
        // user's only token is a CI's, used days ago.
        let gateway = FakeGateway::default();
        gateway.seed_token("ci", NOW + 2 * DAY, Some(NOW - 3 * DAY));
        let outcome = run(
            &gateway,
            &FakeCluster::default(),
            &TokenRotation::default(),
            None,
        )
        .await;
        assert_eq!(reasons(&outcome), [ReasonCode::TokenRotationRefused]);
        assert_eq!(gateway.token_ids(), ["ci"]);
    }

    #[tokio::test]
    async fn a_token_used_alongside_ours_is_never_touched() {
        // A service user shared with a CI: two tokens used within the same
        // minute, none recorded. Neither is renewed nor deleted.
        let gateway = FakeGateway::default();
        gateway.seed_token("ci", NOW + 20 * DAY, Some(NOW - 10));
        gateway.seed_token("t1", NOW + 20 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert_eq!(reasons(&outcome), [ReasonCode::TokenRotationRefused]);
        assert!(outcome.events.is_empty());
        assert_eq!(gateway.token_ids(), ["ci", "t1"]);
        assert!(!outcome.status.contains_key("token"));
        // The recorded id settles it.
        let recorded = TokenStatus {
            id: "t1".into(),
            expires_at: rfc3339(NOW + 20 * DAY),
        };
        let outcome = run(
            &gateway,
            &cluster,
            &TokenRotation::default(),
            Some(&recorded),
        )
        .await;
        assert_eq!(outcome.events[0].0, ReasonCode::TokenRotated);
        assert!(gateway.token_ids().contains(&"ci".to_string()));
        assert!(!gateway.token_ids().contains(&"t1".to_string()));
    }

    #[tokio::test]
    async fn a_secret_another_controller_manages_isnt_rotated() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 10 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        cluster.put_secret("vpn/netbird-operator-token/token", "nbp_t1");
        cluster.set_secret_manager(Some("ExternalSecret netbird-token"));
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(
            reasons(&outcome),
            [
                ReasonCode::TokenExpiringSoon,
                ReasonCode::TokenRotationRefused
            ]
        );
        assert_eq!(gateway.token_ids(), ["t1"]);
        assert_eq!(
            cluster
                .secret("vpn/netbird-operator-token/token")
                .as_deref(),
            Some("nbp_t1")
        );
    }

    #[tokio::test]
    async fn a_secret_that_reverts_keeps_the_old_token() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 20 * DAY, Some(NOW));
        let cluster = FakeCluster::default();
        cluster.put_secret("vpn/netbird-operator-token/token", "nbp_t1");
        cluster.revert_writes(true);
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(reasons(&outcome), [ReasonCode::TokenRotationRefused]);
        assert!(outcome.events.is_empty());
        assert_eq!(outcome.status["token"]["id"], "t1");
        // The new token is dropped, the one still in the Secret kept.
        assert_eq!(gateway.token_ids(), ["t1"]);
    }

    #[tokio::test]
    async fn an_unreadable_expiry_or_a_too_long_window_renews_nothing() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", None, Some(NOW));
        let cluster = FakeCluster::default();
        let outcome = run(&gateway, &cluster, &TokenRotation::default(), None).await;
        assert_eq!(reasons(&outcome), [ReasonCode::TokenRotationRefused]);
        assert_eq!(outcome.status["token"]["id"], "t1");
        assert_eq!(gateway.token_ids(), ["t1"]);

        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 300 * DAY, Some(NOW));
        let rotation = TokenRotation {
            renew_before: "8760h".into(),
            ..TokenRotation::default()
        };
        let outcome = run(&gateway, &cluster, &rotation, None).await;
        assert_eq!(outcome.reason(), ReasonCode::InvalidSpec);
        assert_eq!(gateway.token_ids(), ["t1"]);
    }

    #[tokio::test]
    async fn an_insecure_connection_is_flagged() {
        let gateway = FakeGateway::default();
        gateway.seed_token("t1", NOW + 300 * DAY, Some(NOW));
        let secret = secret();
        let rotation = TokenRotation::default();
        for (url, insecure, flagged) in [
            ("http://netbird.example.com", false, true),
            ("https://netbird.example.com", true, true),
            ("http://netbird.vpn.svc.cluster.local", true, false),
        ] {
            let token = InstanceToken {
                url,
                insecure_skip_verify: insecure,
                rotation: &rotation,
                secret: &secret,
                recorded: None,
            };
            let outcome = reconcile_instance(&gateway, &FakeCluster::default(), &token, NOW).await;
            assert_eq!(outcome.reason(), ReasonCode::Reconciled);
            assert_eq!(
                reasons(&outcome) == [ReasonCode::InsecureConnection],
                flagged,
                "{url}"
            );
        }
    }
}
