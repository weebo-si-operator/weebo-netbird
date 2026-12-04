//! `NetbirdNetwork`: a network with its resources and routers embedded
//! (D6). Resources and routers are separate NetBird objects, matched by
//! name through `status.resources` / `status.routers`; one gone from the
//! spec is deleted. Deleting the network deletes them all (NetBird
//! cascades).

use std::collections::BTreeMap;

use api::network::NetbirdNetwork;
use api::status::NamedId;
use domain::allow_list;
use domain::model::{Kind, Network, NetworkResource, NetworkRouter, Object};
use domain::{Drift, Failure, RemoteWrite};

use super::admission::{check_network, groups_of_network};
use super::{
    Env, Groups, Outcome, Reconcile, cleanup_one, delete, enforce, instance_ready, invalid,
    namespace_of, peer_id, policy_names, recorded_id, sync,
};

/// What the network and its parts ended on.
#[derive(Default)]
struct Parts {
    write: Option<RemoteWrite>,
    drift: Drift,
}

impl Parts {
    fn add(&mut self, synced: &super::Synced) {
        if synced.write.is_some() {
            self.write = synced.write;
        }
        for f in synced.drift.fields() {
            self.drift.note(f, true);
        }
    }
}

fn recorded(list: Option<&Vec<NamedId>>) -> BTreeMap<String, String> {
    list.into_iter()
        .flatten()
        .map(|n| (n.name.clone(), n.id.clone()))
        .collect()
}

async fn sync_all(
    cr: &NetbirdNetwork,
    env: &Env<'_>,
    parts: &mut Parts,
) -> Result<(String, Vec<NamedId>, Vec<NamedId>), Failure> {
    let s = &cr.spec;
    let network = Network {
        name: cr.remote_name(),
        description: s.description.clone(),
    };
    let synced = sync(
        env.gateway,
        &Kind::Network,
        recorded_id(cr.status.as_ref()),
        &Object::Network(network),
    )
    .await?;
    parts.add(&synced);
    let id = synced.id;
    // A new network has none of the recorded parts.
    let fresh = synced.write == Some(RemoteWrite::Created);
    let status = cr.status.as_ref().filter(|_| !fresh);
    let mut groups = Groups::new(env);

    let resource_kind = Kind::NetworkResource {
        network: id.clone(),
    };
    let mut old = recorded(status.map(|s| &s.resources));
    let mut resources = Vec::with_capacity(s.resources.len());
    for r in &s.resources {
        let desired = NetworkResource {
            name: r.name.clone(),
            description: r.description.clone(),
            address: r.address.clone(),
            enabled: r.enabled,
            groups: groups.ids(&r.groups).await?,
        };
        let was = old.remove(&r.name);
        let synced = sync(
            env.gateway,
            &resource_kind,
            was.as_deref(),
            &Object::NetworkResource(desired),
        )
        .await?;
        parts.add(&synced);
        resources.push(NamedId {
            name: r.name.clone(),
            id: synced.id,
        });
    }
    for gone in old.values() {
        delete(env.gateway, &resource_kind, gone).await?;
        parts.write = parts.write.or(Some(RemoteWrite::Drift));
    }

    let router_kind = Kind::NetworkRouter {
        network: id.clone(),
    };
    let mut old = recorded(status.map(|s| &s.routers));
    let mut routers = Vec::with_capacity(s.routers.len());
    for (i, r) in s.routers.iter().enumerate() {
        let key = r.key(i);
        let peer = match &r.peer {
            Some(name) => peer_id(env, name).await?,
            None => String::new(),
        };
        let desired = NetworkRouter {
            peer,
            peer_groups: groups.ids(&r.peer_groups).await?,
            metric: r.metric,
            masquerade: r.masquerade,
            enabled: r.enabled,
        };
        let was = old.remove(&key);
        let synced = sync(
            env.gateway,
            &router_kind,
            was.as_deref(),
            &Object::NetworkRouter(desired),
        )
        .await?;
        parts.add(&synced);
        routers.push(NamedId {
            name: key,
            id: synced.id,
        });
    }
    for gone in old.values() {
        delete(env.gateway, &router_kind, gone).await?;
        parts.write = parts.write.or(Some(RemoteWrite::Drift));
    }
    Ok((id, resources, routers))
}

#[async_trait::async_trait]
impl Reconcile for NetbirdNetwork {
    const KIND: &'static str = "NetbirdNetwork";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let name = self.remote_name();
        let mut parts = Parts::default();
        let result = async {
            check_network(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let groups = policy_names(groups_of_network(&self.spec));
            enforce(
                env.policies,
                Some(env.instance),
                namespace_of(&self.metadata),
                allow_list::Kind::Network,
                &groups,
            )
            .await?;
            sync_all(self, env, &mut parts).await
        }
        .await;
        match result {
            Ok((id, resources, routers)) => {
                let message = match parts.write {
                    Some(RemoteWrite::Created) => format!("network {name:?} created"),
                    Some(_) => format!("network {name:?} synced"),
                    None if !parts.drift.is_empty() => format!("network {name:?} synced"),
                    None => format!("network {name:?} in sync"),
                };
                Outcome::synced(Some(id), message)
                    .wrote(parts.write)
                    .corrected(parts.drift)
                    .field(
                        "resources",
                        serde_json::to_value(resources).unwrap_or_default(),
                    )
                    .field("routers", serde_json::to_value(routers).unwrap_or_default())
            }
            Err(f) => Outcome::failed(f),
        }
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        cleanup_one(
            env,
            &Kind::Network,
            self.spec.deletion_policy,
            recorded_id(self.status.as_ref()),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{World, network};
    use domain::error::ReasonCode;

    #[tokio::test]
    async fn parts_are_matched_by_name_and_removed_ones_deleted() {
        let world = World::default();
        world.cluster.add_group("lan", "g-lan");
        let mut cr = network(
            "home",
            serde_json::json!({
                "resources": [
                    {"name": "nas", "address": "192.168.1.10", "groups": [{"name": "lan"}]},
                    {"name": "printer", "address": "192.168.1.20", "groups": [{"name": "lan"}]}
                ],
                "routers": [{"peerGroups": [{"name": "lan"}]}]
            }),
        );
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let resources: Vec<NamedId> =
            serde_json::from_value(outcome.status["resources"].clone()).unwrap();
        assert_eq!(resources.len(), 2);
        cr.status = Some(api::status::Status {
            remote_id: outcome.remote_id.clone(),
            resources: resources.clone(),
            routers: serde_json::from_value(outcome.status["routers"].clone()).unwrap(),
            ..Default::default()
        });
        world.gateway.clear_writes();
        assert!(
            cr.reconcile(&world.env()).await.write.is_none(),
            "{:?}",
            world.gateway.writes()
        );
        cr.spec.resources.pop();
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.write, Some(RemoteWrite::Drift));
        assert!(world.gateway.object(&resources[1].id).is_none());
    }
}
