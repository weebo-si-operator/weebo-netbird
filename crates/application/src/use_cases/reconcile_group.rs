//! `NetbirdGroup` (cluster-scoped): one NetBird group. Names are unique at
//! creation only (a `PUT` renaming onto a taken name is accepted, spike):
//! a rename is checked first.

use api::group::NetbirdGroup;
use domain::Failure;
use domain::error::ReasonCode;
use domain::model::{Group, Kind, Object};

use super::{
    Env, Outcome, Reconcile, cleanup_one, instance_ready, outcome_of, recorded_id, sync_own,
};

#[async_trait::async_trait]
impl Reconcile for NetbirdGroup {
    const KIND: &'static str = "NetbirdGroup";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let name = self.remote_name();
        let result = async {
            instance_ready(env).await?;
            let remote_id = recorded_id(self.status.as_ref());
            if let Some(id) = remote_id {
                let taken = env
                    .gateway
                    .groups()
                    .await?
                    .into_iter()
                    .any(|g| g.name == name && g.id != id);
                if taken {
                    return Err(Failure::new(
                        ReasonCode::NetbirdObjectAlreadyExists,
                        format!("NetBird already has another group named {name:?}"),
                    ));
                }
            }
            sync_own(
                env,
                &Kind::Group,
                remote_id,
                &Object::Group(Group { name: name.clone() }),
            )
            .await
        }
        .await;
        outcome_of(&Kind::Group, &name, result)
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        let id = recorded_id(self.status.as_ref());
        cleanup_one(env, &Kind::Group, self.spec.deletion_policy, id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{World, group};

    #[tokio::test]
    async fn creates_then_stays_in_sync_then_corrects_a_rename() {
        let world = World::default();
        let mut cr = group("devs");
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let id = outcome.remote_id.clone().unwrap();
        // Recorded as soon as created, not only with the final status.
        let recorded = world.status.0.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["remoteId"], id.as_str());
        assert!(recorded[0]["instance"].is_object());
        cr.status = Some(api::status::Status {
            remote_id: Some(id.clone()),
            ..Default::default()
        });
        world.gateway.clear_writes();
        let outcome = cr.reconcile(&world.env()).await;
        assert!(outcome.write.is_none());
        assert!(world.gateway.writes().is_empty());
        world.gateway.edit(&id, |o| {
            if let Object::Group(g) = o {
                g.name = "other".into()
            }
        });
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.drift.fields(), ["displayName"]);
        // Another group took the name: no duplicate.
        world.gateway.edit(&id, |o| {
            if let Object::Group(g) = o {
                g.name = "other".into()
            }
        });
        world.gateway.seed(
            Kind::Group,
            Object::Group(Group {
                name: "devs".into(),
            }),
        );
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::NetbirdObjectAlreadyExists);
    }

    #[tokio::test]
    async fn waits_for_the_instance_and_deletes_unless_orphaned() {
        let world = World::default();
        world.cluster.set_instance_ready(false);
        let cr = group("devs");
        assert_eq!(
            cr.reconcile(&world.env()).await.reason(),
            ReasonCode::InstanceNotReady
        );
        world.cluster.set_instance_ready(true);
        let id = cr.reconcile(&world.env()).await.remote_id.unwrap();
        let mut cr = cr;
        cr.status = Some(api::status::Status {
            remote_id: Some(id.clone()),
            ..Default::default()
        });
        assert!(cr.cleanup(&world.env()).await.unwrap().is_some());
        assert!(world.gateway.object(&id).is_none());
        // Gone already: nothing to do, no error.
        assert!(cr.cleanup(&world.env()).await.is_ok());
    }
}
