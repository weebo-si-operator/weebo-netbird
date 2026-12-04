//! `NetbirdAccountSettings` (cluster-scoped): the account of the instance.
//! Only the fields the CR sets are compared and written, every other one
//! sent back as read (D9). One per instance: the oldest wins.

use api::account_settings::NetbirdAccountSettings;
use domain::drift::same_set;
use domain::error::ReasonCode;
use domain::model::{AccountSettings, account_drift, canonical_cidr, canonical_domain};
use domain::{Drift, Failure};

use super::admission::check_account_settings;
use super::{Env, Groups, Outcome, Reconcile, cluster_failure, instance_ready, invalid, name_of};

pub fn desired(cr: &NetbirdAccountSettings) -> AccountSettings {
    let s = &cr.spec;
    AccountSettings {
        network_range: s.network_range.as_deref().map(canonical_cidr),
        dns_domain: s.dns_domain.as_deref().map(canonical_domain),
        peer_login_expiration_enabled: s.peer_login_expiration.as_ref().map(|e| e.enabled),
        peer_login_expiration: s.peer_login_expiration.as_ref().and_then(|e| e.duration),
        peer_inactivity_expiration_enabled: s
            .peer_inactivity_expiration
            .as_ref()
            .map(|e| e.enabled),
        peer_inactivity_expiration: s
            .peer_inactivity_expiration
            .as_ref()
            .and_then(|e| e.duration),
        jwt_groups_enabled: s.jwt_groups.as_ref().map(|j| j.enabled),
        jwt_groups_claim_name: s.jwt_groups.as_ref().and_then(|j| j.claim_name.clone()),
        jwt_allow_groups: s.jwt_groups.as_ref().and_then(|j| j.allow_groups.clone()),
        groups_propagation_enabled: s.groups_propagation,
        lazy_connection_enabled: s.lazy_connection,
        auto_update_version: s.auto_update_version.clone(),
        regular_users_view_blocked: s.regular_users_view_blocked,
        routing_peer_dns_resolution_enabled: s.routing_peer_dns_resolution,
    }
}

#[async_trait::async_trait]
impl Reconcile for NetbirdAccountSettings {
    const KIND: &'static str = "NetbirdAccountSettings";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let result: Result<(String, Drift), Failure> = async {
            check_account_settings(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let own = name_of(&self.metadata);
            let on = env
                .cluster
                .account_settings_on(env.instance)
                .await
                .map_err(cluster_failure)?;
            if let Some(oldest) = on.first().filter(|o| o.as_str() != own) {
                return Err(Failure::new(
                    ReasonCode::AccountSettingsConflict,
                    format!(
                        "NetbirdAccountSettings {oldest:?} already drives {}",
                        env.instance
                    ),
                ));
            }
            let (id, remote) = env.gateway.account().await?;
            let mut desired = desired(self);
            let mut drift = account_drift(&mut desired, &remote);
            if !drift.is_empty() {
                env.gateway.update_account(&id, &desired).await?;
            }
            if let Some(dns) = &self.spec.dns {
                let wanted = Groups::new(env)
                    .ids(&dns.disabled_management_groups)
                    .await?;
                let remote = env.gateway.dns_disabled_groups().await?;
                if !same_set(&wanted, &remote) {
                    env.gateway.set_dns_disabled_groups(&wanted).await?;
                    drift.note("dns.disabledManagementGroups", true);
                }
            }
            Ok((id, drift))
        }
        .await;
        match result {
            Ok((id, drift)) => {
                let message = if drift.is_empty() {
                    "account settings in sync"
                } else {
                    "account settings synced"
                };
                Outcome::synced(Some(id), message).corrected(drift)
            }
            Err(f) => Outcome::failed(f),
        }
    }

    /// The settings stay as they are: there is no "default" to go back to.
    async fn cleanup(&self, _env: &Env<'_>) -> Result<Option<String>, Failure> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{World, account_settings};

    #[tokio::test]
    async fn writes_only_what_the_cr_sets_and_only_the_oldest_applies() {
        let world = World::default();
        let cr = account_settings("main", serde_json::json!({"lazyConnection": true}));
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_eq!(outcome.drift.fields(), ["lazyConnection"]);
        assert_eq!(
            world.gateway.account_settings().lazy_connection_enabled,
            Some(true)
        );
        assert!(cr.reconcile(&world.env()).await.write.is_none());

        world
            .cluster
            .set_account_settings(vec!["older".into(), "main".into()]);
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::AccountSettingsConflict);
    }

    #[tokio::test]
    async fn non_canonical_values_are_written_canonical() {
        let world = World::default();
        let cr = account_settings(
            "main",
            serde_json::json!({"networkRange": "100.64.7.1/16", "dnsDomain": "Weebo.INT."}),
        );
        assert_eq!(
            cr.reconcile(&world.env()).await.reason(),
            ReasonCode::Reconciled
        );
        let stored = world.gateway.account_settings();
        assert_eq!(stored.network_range.as_deref(), Some("100.64.0.0/16"));
        assert_eq!(stored.dns_domain.as_deref(), Some("weebo.int"));
        assert!(cr.reconcile(&world.env()).await.write.is_none());
    }
}
