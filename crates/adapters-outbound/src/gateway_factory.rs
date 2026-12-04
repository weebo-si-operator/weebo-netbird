//! One [`NetbirdGateway`] per instance — a `NetbirdInstance` or a
//! `NetbirdLocalInstance` — built on every call: the instance comes from
//! the kit's [`Instances`], its token is read fresh from `tokenSecretRef`
//! (a renewed token takes effect at once, D11) and its CA from
//! `tls.caSecretRef`. The HTTP client (its connection pool) is kept per
//! URL, TLS options and CA; the in-flight limit and the rate-limit pause
//! ([`MeteredGateway`]) per NetBird server ([`server_key`]), whichever
//! instances reach it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use api::common::TlsOptions;
use api::{Instance, LocalInstance};
use application::ports::{BoundInstance, GatewayFactory, GatewayFactoryError, RemoteGateway};
use kube::{Client, ResourceExt};
use netbird_client::Client as NetbirdClient;
use weebo_kit_adapters::{
    Instances, Resolved, TokenSecretError, read_local_instance_token, read_secret_key,
};
use weebo_kit_api::SecretKeyRef;

use crate::metered::{Limiter, MeteredGateway, max_inflight};
use crate::netbird_gateway::NetbirdGateway;

/// The operator's instances, both kinds: also its `InstanceDirectory`.
pub type OperatorInstances = Instances<Instance, LocalInstance>;

/// How many HTTP clients are kept: one per instance, with room for the
/// ones a rotated CA or an edited URL leaves behind.
const MAX_HTTP_CLIENTS: usize = 256;

/// What an HTTP client depends on: the server, `insecureSkipVerify`, the
/// CA's PEM.
type HttpKey = (String, bool, Option<Vec<u8>>);

/// A NetBird server's identity: its URL with the scheme and host
/// lowercased, the default port explicit, no trailing `/`. Two instances
/// with the same key manage the same objects.
pub fn server_key(url: &str) -> String {
    match reqwest::Url::parse(url.trim()) {
        Ok(u) => format!(
            "{}://{}:{}{}",
            u.scheme(),
            u.host_str().unwrap_or_default(),
            u.port_or_known_default().unwrap_or_default(),
            u.path().trim_end_matches('/')
        ),
        Err(_) => url.trim().trim_end_matches('/').to_ascii_lowercase(),
    }
}

/// Where an instance is reached: its URL, token, TLS options, and whether
/// it is a local one (its token Secret must then opt in).
pub struct Endpoint {
    pub url: String,
    pub token: SecretKeyRef,
    pub tls: TlsOptions,
    pub local: bool,
}

/// The endpoint of a resolved instance. `Err` for a local instance
/// without `spec.external` (managed mode doesn't exist yet).
pub fn endpoint(instance: &Resolved<Instance, LocalInstance>) -> Result<Endpoint, String> {
    match instance {
        Resolved::Cluster(i) => Ok(Endpoint {
            url: i.spec.url.clone(),
            token: i.spec.token_secret_ref.clone(),
            tls: i.spec.tls.clone(),
            local: false,
        }),
        Resolved::Local(l) => {
            let namespace = l.namespace().unwrap_or_default();
            let external = l
                .spec
                .external
                .as_ref()
                .ok_or_else(|| "spec.external is required".to_string())?;
            Ok(Endpoint {
                url: external.url.clone(),
                token: external.token_secret_ref.in_namespace(&namespace),
                tls: l.spec.tls.in_namespace(&namespace),
                local: true,
            })
        }
    }
}

pub struct NetbirdGatewayFactory {
    client: Client,
    instances: Arc<OperatorInstances>,
    http: Mutex<HashMap<HttpKey, reqwest::Client>>,
    /// One per server key, never dropped: a handful of servers.
    limiters: Mutex<HashMap<String, Arc<Limiter>>>,
}

impl NetbirdGatewayFactory {
    pub fn new(client: Client, instances: Arc<OperatorInstances>) -> Self {
        Self {
            client,
            instances,
            http: Mutex::default(),
            limiters: Mutex::default(),
        }
    }

    fn limiter(&self, url: &str) -> Arc<Limiter> {
        let mut limiters = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        limiters
            .entry(server_key(url))
            .or_insert_with(|| Arc::new(Limiter::new(max_inflight())))
            .clone()
    }

    fn http(
        &self,
        url: &str,
        tls: &TlsOptions,
        ca: Option<Vec<u8>>,
    ) -> Result<reqwest::Client, GatewayFactoryError> {
        let key = (url.to_string(), tls.insecure_skip_verify, ca);
        // Plain values: a panic mid-insert leaves the map usable.
        let mut clients = self.http.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(http) = clients.get(&key) {
            return Ok(http.clone());
        }
        let http = NetbirdClient::http_client(key.2.as_deref(), tls.insecure_skip_verify)
            .map_err(|e| GatewayFactoryError::InvalidSpec(format!("tls: {e}")))?;
        if clients.len() >= MAX_HTTP_CLIENTS
            && let Some(old) = clients.keys().next().cloned()
        {
            clients.remove(&old);
        }
        clients.insert(key, http.clone());
        Ok(http)
    }

    async fn ca(&self, tls: &TlsOptions) -> Result<Option<Vec<u8>>, GatewayFactoryError> {
        let Some(r) = &tls.ca_secret_ref else {
            return Ok(None);
        };
        read_secret_key(&self.client, r)
            .await
            .map_err(GatewayFactoryError::Kubernetes)?
            .map(Some)
            .ok_or_else(|| {
                GatewayFactoryError::InvalidSpec(format!(
                    "tls.caSecretRef {}/{} has no key {:?}",
                    r.namespace, r.name, r.key
                ))
            })
    }
}

/// A token Secret's value. A local instance's token is only read from a
/// Secret labelled for it (`netbird.weebo.io/instance-token: "true"`):
/// the operator reads with its own rights, and the CR names the URL the
/// token is sent to.
pub async fn read_token(
    client: &Client,
    secret_ref: &SecretKeyRef,
    local: bool,
) -> Result<String, GatewayFactoryError> {
    let where_ = || {
        format!(
            "tokenSecretRef: secret {}/{} key {:?}",
            secret_ref.namespace, secret_ref.name, secret_ref.key
        )
    };
    let bytes = if local {
        read_local_instance_token(client, secret_ref, &api::ANNOTATIONS)
            .await
            .map_err(|e| match e {
                TokenSecretError::NotAllowed { .. } => {
                    GatewayFactoryError::TokenNotAllowed(e.to_string())
                }
                TokenSecretError::Kubernetes(e) => GatewayFactoryError::Kubernetes(e),
            })?
    } else {
        read_secret_key(client, secret_ref)
            .await
            .map_err(GatewayFactoryError::Kubernetes)?
    }
    .ok_or_else(|| GatewayFactoryError::TokenSecret(format!("{} not found", where_())))?;
    let token = String::from_utf8(bytes)
        .map_err(|_| GatewayFactoryError::TokenSecret(format!("{} is not UTF-8", where_())))?;
    // A token written with `echo` carries a trailing newline.
    Ok(token.trim().to_string())
}

#[async_trait::async_trait]
impl GatewayFactory for NetbirdGatewayFactory {
    async fn gateway_for(
        &self,
        bound: &BoundInstance,
    ) -> Result<Arc<dyn RemoteGateway>, GatewayFactoryError> {
        let instance = self
            .instances
            .get(bound)
            .await
            .map_err(|e| GatewayFactoryError::Kubernetes(e.to_string()))?
            .ok_or_else(|| GatewayFactoryError::InstanceNotFound(bound.clone()))?;
        let endpoint = endpoint(&instance).map_err(GatewayFactoryError::InvalidSpec)?;
        let token = read_token(&self.client, &endpoint.token, endpoint.local).await?;
        let ca = self.ca(&endpoint.tls).await?;
        let http = self.http(&endpoint.url, &endpoint.tls, ca)?;
        let client = NetbirdClient::new(&endpoint.url, token, http)
            .map_err(GatewayFactoryError::InvalidSpec)?;
        Ok(Arc::new(MeteredGateway::new(
            Arc::new(NetbirdGateway::new(client)),
            self.limiter(&endpoint.url),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_server_whatever_the_spelling() {
        let key = server_key("https://nb.example.com");
        for same in [
            "https://NB.example.com/",
            "https://nb.example.com:443",
            " https://nb.example.com// ",
        ] {
            assert_eq!(server_key(same), key, "{same}");
        }
        assert_ne!(server_key("http://nb.example.com"), key);
        assert_ne!(server_key("https://nb.example.com/other"), key);
    }
}
