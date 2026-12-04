//! A client of the NetBird management REST API (`<url>/api/...`), written by
//! hand (RFC 0010, D1): the OpenAPI spec is `0.0.1`, unversioned, and its
//! fields move between releases. Only the fields the operator owns are
//! typed ([`models`]); every other field of an object read back is kept in
//! its `rest` map and sent again on a `PUT`, which replaces the whole
//! object (D9). The contract tests (`tests/contract.rs`) and the live suite
//! (`tests/live.rs`, `task test:live-netbird`) pin the behaviour of
//! `netbirdio/netbird-server:0.84.1` (`docs/spike.md`).

pub mod models;

use std::time::Duration;

use reqwest::{Method, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Per-request timeout: a hung server must not hold a reconcile forever.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A failed call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No HTTP answer (DNS, connection, timeout).
    Transport(String),
    /// An HTTP error answer: NetBird's `{"message", "code"}` body, or the
    /// raw body cut short.
    Status { status: u16, message: String },
    /// A 2xx answer that doesn't parse.
    Decode(String),
}

impl Error {
    /// The HTTP status, when NetBird answered.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Transport(e) => write!(f, "{e}"),
            Error::Status { status, message } => write!(f, "{status}: {message}"),
            Error::Decode(e) => write!(f, "unexpected answer: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// One NetBird server, one token.
#[derive(Clone)]
pub struct Client {
    base: Url,
    token: String,
    http: reqwest::Client,
}

impl Client {
    /// `url`: the server's base URL (the API is under `<url>/api`); `token`:
    /// a personal access token, sent as `Authorization: Token <pat>`.
    pub fn new(url: &str, token: impl Into<String>, http: reqwest::Client) -> Result<Self, String> {
        let base = Url::parse(url).map_err(|e| format!("url {url:?}: {e}"))?;
        if base.cannot_be_a_base() || !matches!(base.scheme(), "http" | "https") {
            return Err(format!("url {url:?}: not an http(s) base URL"));
        }
        Ok(Self {
            base,
            token: token.into(),
            http,
        })
    }

    /// The HTTP client: rustls, the platform trust store plus `ca` (a PEM
    /// bundle) when given, the request timeout.
    pub fn http_client(ca: Option<&[u8]>, insecure: bool) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder().timeout(REQUEST_TIMEOUT);
        if let Some(pem) = ca {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| format!("parsing the CA bundle: {e}"))?;
            if certs.is_empty() {
                return Err("the CA bundle holds no PEM certificate".into());
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        if insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder
            .build()
            .map_err(|e| format!("building the HTTP client: {e}"))
    }

    /// `<url>/api/<segments…>`, each segment percent-encoded.
    pub fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push("api").extend(segments);
        }
        url
    }

    async fn call<B: Serialize + ?Sized>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&B>,
        auth: bool,
    ) -> Result<String, Error> {
        let mut request = self.http.request(method, self.url(segments));
        if auth {
            request = request.header("Authorization", format!("Token {}", self.token));
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| Error::Transport(e.to_string()))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| Error::Transport(e.to_string()))?;
        if status.is_success() {
            return Ok(text);
        }
        Err(Error::Status {
            status: status.as_u16(),
            message: message_of(status, &text),
        })
    }

    async fn json<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&B>,
    ) -> Result<T, Error> {
        let text = self.call(method, segments, body, true).await?;
        serde_json::from_str(&text).map_err(|e| Error::Decode(e.to_string()))
    }

    pub async fn get<T: DeserializeOwned>(&self, segments: &[&str]) -> Result<T, Error> {
        self.json(Method::GET, segments, None::<&()>).await
    }

    /// `None` on a 404: the object is gone.
    pub async fn get_opt<T: DeserializeOwned>(
        &self,
        segments: &[&str],
    ) -> Result<Option<T>, Error> {
        match self.get(segments).await {
            Ok(found) => Ok(Some(found)),
            Err(e) if e.status() == Some(404) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn post<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        segments: &[&str],
        body: &B,
    ) -> Result<T, Error> {
        self.json(Method::POST, segments, Some(body)).await
    }

    pub async fn put<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        segments: &[&str],
        body: &B,
    ) -> Result<T, Error> {
        self.json(Method::PUT, segments, Some(body)).await
    }

    /// Answers `{}` on success.
    pub async fn delete(&self, segments: &[&str]) -> Result<(), Error> {
        self.call(Method::DELETE, segments, None::<&()>, true)
            .await
            .map(|_| ())
    }

    /// `GET /api/instance` — unauthenticated: whether `/api/setup` is
    /// still open.
    pub async fn instance_status(&self) -> Result<models::InstanceStatus, Error> {
        let text = self
            .call(Method::GET, &["instance"], None::<&()>, false)
            .await?;
        serde_json::from_str(&text).map_err(|e| Error::Decode(e.to_string()))
    }

    /// `POST /api/setup` — unauthenticated, accepted once (`412` after).
    pub async fn setup(
        &self,
        request: &models::SetupRequest,
    ) -> Result<models::SetupResponse, Error> {
        let text = self
            .call(Method::POST, &["setup"], Some(request), false)
            .await?;
        serde_json::from_str(&text).map_err(|e| Error::Decode(e.to_string()))
    }

    /// `GET /api/instance/version` (authenticated).
    pub async fn version(&self) -> Result<models::InstanceVersion, Error> {
        self.get(&["instance", "version"]).await
    }
}

/// NetBird's error `message`, or the body cut to 200 characters.
fn message_of(status: StatusCode, body: &str) -> String {
    #[derive(serde::Deserialize)]
    struct NetbirdError {
        message: String,
    }
    match serde_json::from_str::<NetbirdError>(body) {
        Ok(e) => e.message,
        Err(_) if body.trim().is_empty() => status.to_string(),
        Err(_) => body.chars().take(200).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(url: &str) -> Result<Client, String> {
        Client::new(url, "t", reqwest::Client::new())
    }

    #[test]
    fn paths_hang_off_the_base_url() {
        let c = client("https://example.com/sub/").unwrap();
        assert_eq!(
            c.url(&["groups", "a b"]).as_str(),
            "https://example.com/sub/api/groups/a%20b"
        );
        let c = client("http://netbird.vpn.svc").unwrap();
        assert_eq!(
            c.url(&["instance", "version"]).as_str(),
            "http://netbird.vpn.svc/api/instance/version"
        );
    }

    #[test]
    fn only_http_base_urls_are_accepted() {
        assert!(client("not a url").is_err());
        assert!(client("mailto:someone@example.com").is_err());
        assert!(client("ftp://example.com").is_err());
    }

    #[test]
    fn the_error_message_is_netbirds() {
        assert_eq!(
            message_of(
                StatusCode::CONFLICT,
                r#"{"message":"group with name x already exists","code":409}"#
            ),
            "group with name x already exists"
        );
        assert_eq!(message_of(StatusCode::BAD_GATEWAY, ""), "502 Bad Gateway");
    }

    #[test]
    fn a_bundle_without_certificates_is_refused() {
        assert!(Client::http_client(Some(b"not a pem"), false).is_err());
        assert!(Client::http_client(None, true).is_ok());
    }
}
