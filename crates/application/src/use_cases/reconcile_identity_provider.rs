//! `NetbirdIdentityProvider` (cluster-scoped). NetBird never returns the
//! client secret: the status keeps the hash of the one sent, a new value
//! in the `Secret` is sent again.

use api::identity_provider::NetbirdIdentityProvider;
use domain::error::ReasonCode;
use domain::model::{IdentityProvider, Kind, Object};
use domain::{Failure, RemoteWrite};
use sha2::{Digest, Sha256};

use super::admission::check_identity_provider;
use super::{
    Env, Outcome, Reconcile, cleanup_one, cluster_failure, instance_ready, invalid, recorded_id,
    sync_own_or_create, synced_message,
};

const KIND: Kind = Kind::IdentityProvider;

fn hash(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn secret(env: &Env<'_>, r: &api::common::SecretKeyRef) -> Result<String, Failure> {
    env.cluster
        .secret_value(r)
        .await
        .map_err(cluster_failure)?
        .ok_or_else(|| {
            Failure::new(
                ReasonCode::ReferenceNotReady,
                format!("Secret {}/{} has no key {:?}", r.namespace, r.name, r.key),
            )
        })
}

#[async_trait::async_trait]
impl Reconcile for NetbirdIdentityProvider {
    const KIND: &'static str = "NetbirdIdentityProvider";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let name = self.remote_name();
        let result = async {
            check_identity_provider(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let client_id = secret(env, &self.spec.client_id_secret_ref).await?;
            let client_secret = secret(env, &self.spec.client_secret_ref).await?;
            let hashed = hash(&client_secret);
            let created = IdentityProvider {
                idp_type: self.spec.idp_type.wire().to_string(),
                name: name.clone(),
                issuer: self.spec.issuer.clone(),
                client_id,
                client_secret: Some(client_secret),
            };
            let mut desired = created.clone();
            let recorded = self
                .status
                .as_ref()
                .and_then(|s| s.client_secret_hash.as_deref());
            let remote_id = recorded_id(self.status.as_ref());
            let secret_changed = remote_id.is_some() && recorded != Some(hashed.as_str());
            if !secret_changed {
                // Sent at creation only; a PUT without it keeps the stored one.
                if remote_id.is_some() {
                    desired.client_secret = None;
                }
            }
            // A recreated IdP (gone from NetBird) gets its secret again.
            let mut synced = sync_own_or_create(
                env,
                &KIND,
                remote_id,
                &Object::IdentityProvider(desired.clone()),
                &Object::IdentityProvider(created),
            )
            .await?;
            if secret_changed && synced.write.is_none() && synced.drift.is_empty() {
                env.gateway
                    .update(&KIND, &synced.id, &Object::IdentityProvider(desired))
                    .await?;
                synced.drift.note("clientSecret", true);
            }
            Ok::<_, Failure>((synced, hashed))
        }
        .await;
        match result {
            Ok((synced, hashed)) => {
                let message = synced_message(&KIND, &name, &synced);
                let write = synced
                    .write
                    .or((!synced.drift.is_empty()).then_some(RemoteWrite::Drift));
                Outcome::synced(Some(synced.id), message)
                    .wrote(write)
                    .corrected(synced.drift)
                    .field("clientSecretHash", hashed)
            }
            Err(f) => Outcome::failed(f),
        }
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        let id = recorded_id(self.status.as_ref());
        cleanup_one(env, &KIND, self.spec.deletion_policy, id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{World, identity_provider};

    #[tokio::test]
    async fn a_new_client_secret_is_sent_again() {
        let world = World::default();
        world.cluster.put_secret("auth/idp/id", "client");
        world.cluster.put_secret("auth/idp/secret", "s1");
        let mut cr = identity_provider("sso");
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        cr.status = Some(api::status::Status {
            remote_id: outcome.remote_id.clone(),
            client_secret_hash: outcome.status["clientSecretHash"]
                .as_str()
                .map(String::from),
            ..Default::default()
        });
        world.gateway.clear_writes();
        assert!(cr.reconcile(&world.env()).await.write.is_none());
        world.cluster.put_secret("auth/idp/secret", "s2");
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.drift.fields(), ["clientSecret"]);
        assert_eq!(world.gateway.writes().len(), 1);

        // Deleted in NetBird: recreated with its secret, hash unchanged.
        cr.status.as_mut().unwrap().client_secret_hash = Some(hash("s2"));
        let id = outcome.remote_id.unwrap();
        crate::ports::RemoteGateway::delete(&world.gateway, &KIND, &id)
            .await
            .unwrap();
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.write, Some(RemoteWrite::Created));
        let id = outcome.remote_id.unwrap();
        assert_eq!(world.gateway.key_value(&id).as_deref(), Some("s2"));
    }
}
