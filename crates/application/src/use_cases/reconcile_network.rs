//! `NetbirdNetwork`: a network with its resources and routers embedded
//! (D6). Resources and routers are separate NetBird objects, matched by
//! name through `status.resources` / `status.routers`; one gone from the
//! spec is deleted. Deleting the network deletes them all (NetBird
//! cascades).

use std::collections::BTreeMap;

use api::network::NetbirdNetwork;
use api::status::NamedId;
use domain::allow_list;
use domain::error::ReasonCode;
use domain::model::{Kind, Network, NetworkResource, NetworkRouter, Object, canonical_address};
use domain::{Drift, Failure, RemoteWrite};

use super::admission::{check_network, groups_of_network, peers_of_network};
use super::{
    Env, Groups, Outcome, Peers, Reconcile, cleanup_one, delete, enforce, instance_ready, invalid,
    namespace_of, policy_names, recorded_id, sync, sync_own,
};

/// What the network and its parts ended on, kept on a failure too: the
/// ids already known are recorded, so a retry never creates them again.
#[derive(Default)]
struct Parts {
    /// The network's own write (a part's is a sync of the network).
    write: Option<RemoteWrite>,
    drift: Drift,
    id: Option<String>,
    resources: Option<Vec<NamedId>>,
    routers: Option<Vec<NamedId>>,
    /// `status.peers`, once every router's peer resolved.
    peers: Option<serde_json::Value>,
}

impl Parts {
    fn add(&mut self, synced: &super::Synced) {
        if synced.write.is_some() {
            self.write = self.write.or(Some(RemoteWrite::Drift));
        }
        for f in synced.drift.fields() {
            self.drift.note(f, true);
        }
    }

    /// The status fields of what is known so far.
    fn record(self, outcome: Outcome) -> Outcome {
        let mut outcome = outcome.wrote(self.write).corrected(self.drift);
        outcome.remote_id = outcome.remote_id.or(self.id);
        for (field, list) in [("resources", self.resources), ("routers", self.routers)] {
            if let Some(list) = list {
                outcome = outcome.field(field, serde_json::to_value(list).unwrap_or_default());
            }
        }
        match self.peers {
            Some(peers) => outcome.field("peers", peers),
            None => outcome,
        }
    }
}

fn recorded(list: Option<&Vec<NamedId>>) -> BTreeMap<String, String> {
    list.into_iter()
        .flatten()
        .map(|n| (n.name.clone(), n.id.clone()))
        .collect()
}

/// The parts synced so far and those still recorded, not yet visited.
fn known(done: &[NamedId], old: &BTreeMap<String, String>) -> Vec<NamedId> {
    let rest = old.iter().map(|(name, id)| NamedId {
        name: name.clone(),
        id: id.clone(),
    });
    done.iter().cloned().chain(rest).collect()
}

/// Writes `status.<field>` at once, after a part was created or deleted:
/// a pass cut short (pod killed) before its final patch must not leave
/// it unrecorded, or the next pass creates it again (an orphan).
async fn record_parts(env: &Env<'_>, field: &str, list: Option<&[NamedId]>) -> Result<(), Failure> {
    env.status
        .record(serde_json::json!({ field: list }))
        .await
        .map_err(super::cluster_failure)
}

/// The first NetBird policy whose rules name one of `ids` (network
/// resource ids) as `sourceResource` or `destinationResource`, as
/// `(resource id, policy name)`. NetBird 0.84.1 deletes such a resource
/// and leaves the rule naming nothing (docs/spike.md): the operator
/// refuses to instead (`ResourceInUse`).
async fn used_resource(
    env: &Env<'_>,
    ids: &[&String],
) -> Result<Option<(String, String)>, Failure> {
    if ids.is_empty() {
        return Ok(None);
    }
    for pid in env.gateway.ids(&Kind::Policy).await? {
        let Some(Object::Policy(p)) = env.gateway.read(&Kind::Policy, &pid).await? else {
            continue;
        };
        let named = (p.rules.iter())
            .flat_map(|r| [&r.source_resource, &r.destination_resource])
            .flatten()
            .find(|r| ids.contains(&&r.id));
        if let Some(r) = named {
            return Ok(Some((r.id.clone(), p.name)));
        }
    }
    Ok(None)
}

fn in_use(resource: &str, policy: &str) -> Failure {
    Failure::new(
        ReasonCode::ResourceInUse,
        format!(
            "network resource {resource:?} is used by the NetBird policy {policy:?}: remove it from the policy first"
        ),
    )
}

async fn sync_all(cr: &NetbirdNetwork, env: &Env<'_>, parts: &mut Parts) -> Result<(), Failure> {
    let s = &cr.spec;
    let network = Network {
        name: cr.remote_name(),
        description: s.description.clone(),
    };
    let synced = sync_own(
        env,
        &Kind::Network,
        recorded_id(cr.status.as_ref()),
        &Object::Network(network),
    )
    .await?;
    parts.write = synced.write;
    for f in synced.drift.fields() {
        parts.drift.note(f, true);
    }
    let id = synced.id;
    parts.id = Some(id.clone());
    // A new network has none of the recorded parts.
    let fresh = synced.write == Some(RemoteWrite::Created);
    let status = cr.status.as_ref().filter(|_| !fresh);
    if fresh {
        parts.resources = Some(Vec::new());
        parts.routers = Some(Vec::new());
    }
    let mut groups = Groups::new(env);
    let mut peers = Peers::new(env, cr.status.as_ref(), &cr.metadata);

    let resource_kind = Kind::NetworkResource {
        network: id.clone(),
    };
    let mut old = recorded(status.map(|s| &s.resources));
    let mut resources = Vec::with_capacity(s.resources.len());
    for r in &s.resources {
        let desired = NetworkResource {
            name: r.name.clone(),
            description: r.description.clone(),
            address: canonical_address(&r.address),
            enabled: r.enabled,
            groups: groups.ids(&r.groups).await?,
        };
        let was = old.get(&r.name).cloned();
        let synced = sync(
            env.gateway,
            &resource_kind,
            was.as_deref(),
            &Object::NetworkResource(desired),
        )
        .await?;
        old.remove(&r.name);
        parts.add(&synced);
        resources.push(NamedId {
            name: r.name.clone(),
            id: synced.id,
        });
        parts.resources = Some(known(&resources, &old));
        if synced.write == Some(RemoteWrite::Created) {
            record_parts(env, "resources", parts.resources.as_deref()).await?;
        }
    }
    if let Some((used, policy)) = used_resource(env, &old.values().collect::<Vec<_>>()).await? {
        let name =
            (old.iter().find(|(_, id)| **id == used)).map_or(used.clone(), |(n, _)| n.clone());
        parts.resources = Some(known(&resources, &old));
        return Err(in_use(&name, &policy));
    }
    while let Some((name, gone)) = old.pop_first() {
        if let Err(f) = delete(env.gateway, &resource_kind, &gone).await {
            old.insert(name, gone);
            parts.resources = Some(known(&resources, &old));
            return Err(f);
        }
        parts.write = parts.write.or(Some(RemoteWrite::Drift));
        parts.resources = Some(known(&resources, &old));
        record_parts(env, "resources", parts.resources.as_deref()).await?;
    }
    parts.resources = Some(resources);

    let router_kind = Kind::NetworkRouter {
        network: id.clone(),
    };
    let mut old = recorded(status.map(|s| &s.routers));
    let mut routers = Vec::with_capacity(s.routers.len());
    for r in &s.routers {
        let key = r.name.clone();
        let peer = match &r.peer {
            Some(name) => peers.id(name).await?,
            None => String::new(),
        };
        let desired = NetworkRouter {
            peer,
            peer_groups: groups.ids(&r.peer_groups).await?,
            metric: r.metric,
            masquerade: r.masquerade,
            enabled: r.enabled,
        };
        let was = old.get(&key).cloned();
        let synced = sync(
            env.gateway,
            &router_kind,
            was.as_deref(),
            &Object::NetworkRouter(desired),
        )
        .await?;
        old.remove(&key);
        parts.add(&synced);
        routers.push(NamedId {
            name: key,
            id: synced.id,
        });
        parts.routers = Some(known(&routers, &old));
        if synced.write == Some(RemoteWrite::Created) {
            record_parts(env, "routers", parts.routers.as_deref()).await?;
        }
    }
    while let Some((name, gone)) = old.pop_first() {
        if let Err(f) = delete(env.gateway, &router_kind, &gone).await {
            old.insert(name, gone);
            parts.routers = Some(known(&routers, &old));
            return Err(f);
        }
        parts.write = parts.write.or(Some(RemoteWrite::Drift));
        parts.routers = Some(known(&routers, &old));
        record_parts(env, "routers", parts.routers.as_deref()).await?;
    }
    parts.routers = Some(routers);
    parts.peers = Some(peers.status());
    Ok(())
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
                (&groups, &peers_of_network(&self.spec)),
            )
            .await?;
            sync_all(self, env, &mut parts).await
        }
        .await;
        let message = match (&result, parts.write) {
            (Err(_), _) => String::new(),
            (Ok(()), Some(RemoteWrite::Created)) => format!("network {name:?} created"),
            (Ok(()), Some(_)) => format!("network {name:?} synced"),
            (Ok(()), None) if !parts.drift.is_empty() => format!("network {name:?} synced"),
            (Ok(()), None) => format!("network {name:?} in sync"),
        };
        let outcome = match result {
            Ok(()) => Outcome::synced(None, message),
            Err(f) => Outcome::failed(f),
        };
        parts.record(outcome)
    }

    /// NetBird deletes the network's resources with it: refused while a
    /// policy names one (`ResourceInUse`), as for a single resource.
    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        let recorded = (self.status.iter()).flat_map(|s| &s.resources);
        if self.spec.deletion_policy == api::common::DeletionPolicy::Delete
            && recorded_id(self.status.as_ref()).is_some()
            && let Some((used, policy)) =
                used_resource(env, &recorded.clone().map(|r| &r.id).collect::<Vec<_>>()).await?
        {
            let name = recorded
                .into_iter()
                .find(|r| r.id == used)
                .map_or(used, |r| r.name.clone());
            return Err(in_use(&name, &policy));
        }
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
                "routers": [{"name": "lan", "peerGroups": [{"name": "lan"}]}]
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

    #[tokio::test]
    async fn a_failed_pass_keeps_what_it_created() {
        let world = World::default();
        world.cluster.add_group("lan", "g-lan");
        let mut cr = network(
            "home",
            serde_json::json!({
                "resources": [
                    {"name": "nas", "address": "192.168.1.10", "groups": [{"name": "lan"}]},
                    {"name": "printer", "address": "192.168.1.20", "groups": [{"name": "late"}]}
                ]
            }),
        );
        let outcome = cr.reconcile(&world.env()).await;
        assert!(outcome.ready.is_err());
        let id = outcome.remote_id.clone().expect("the network is recorded");
        let resources: Vec<NamedId> =
            serde_json::from_value(outcome.status["resources"].clone()).unwrap();
        assert_eq!(resources.len(), 1, "nas is recorded");
        cr.status = Some(api::status::Status {
            remote_id: Some(id.clone()),
            resources,
            ..Default::default()
        });

        world.cluster.add_group("late", "g-late");
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_eq!(outcome.remote_id.as_deref(), Some(id.as_str()));
        // Only the printer was created; the network was not.
        assert_eq!(outcome.ready.unwrap(), r#"network "home" synced"#);
        assert_eq!(outcome.write, Some(RemoteWrite::Drift));
    }

    /// The status as `env.status` left it, the final patch lost (the pod
    /// killed before it).
    fn recorded_status(world: &World) -> api::status::Status {
        let mut merged = serde_json::Map::new();
        for fields in world.status.0.lock().unwrap().iter() {
            merged.extend(fields.as_object().unwrap().clone());
        }
        serde_json::from_value(merged.into()).unwrap()
    }

    #[tokio::test]
    async fn parts_are_recorded_as_soon_as_they_are_created() {
        let world = World::default();
        world.cluster.add_group("lan", "g-lan");
        let mut cr = network(
            "home",
            serde_json::json!({
                "resources": [{"name": "nas", "address": "192.168.1.10", "groups": [{"name": "lan"}]}],
                "routers": [
                    {"name": "a", "peerGroups": [{"name": "lan"}]},
                    {"name": "b", "peer": "gw"}
                ]
            }),
        );
        // Fails at router `b` (no such peer yet), after `nas` and `a`.
        assert!(cr.reconcile(&world.env()).await.ready.is_err());
        cr.status = Some(recorded_status(&world));
        let status = cr.status.as_ref().unwrap();
        assert_eq!(status.resources.len(), 1);
        assert_eq!(status.routers.len(), 1);

        world.gateway.add_peer("p-gw", "gw");
        world.gateway.clear_writes();
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        assert_eq!(world.gateway.writes(), ["create network router"]);

        // A removed part's delete is recorded at once too.
        cr.status = Some(recorded_status(&world));
        cr.spec.routers.pop();
        cr.reconcile(&world.env()).await;
        assert_eq!(recorded_status(&world).routers.len(), 1);
    }

    #[tokio::test]
    async fn a_resource_a_policy_names_is_not_deleted() {
        use domain::model::{Action, Policy, PolicyRule, Protocol, ResourceRef};
        let world = World::default();
        let mut cr = network(
            "home",
            serde_json::json!({"resources": [
                {"name": "nas", "address": "192.168.1.10"},
                {"name": "printer", "address": "192.168.1.20"}
            ]}),
        );
        world.gateway.seed(
            Kind::Policy,
            Object::Policy(Policy {
                name: "other".into(),
                description: String::new(),
                enabled: true,
                rules: Vec::new(),
                source_posture_checks: None,
            }),
        );
        cr.reconcile(&world.env()).await;
        cr.status = Some(recorded_status(&world));
        let printer = cr.status.as_ref().unwrap().resources[1].id.clone();
        world.gateway.seed(
            Kind::Policy,
            Object::Policy(Policy {
                name: "print".into(),
                description: String::new(),
                enabled: true,
                rules: vec![PolicyRule {
                    name: "r".into(),
                    description: String::new(),
                    enabled: true,
                    action: Action::Accept,
                    bidirectional: false,
                    protocol: Protocol::All,
                    ports: Vec::new(),
                    port_ranges: Vec::new(),
                    sources: vec!["g".into()],
                    destinations: Vec::new(),
                    source_resource: None,
                    destination_resource: Some(ResourceRef {
                        id: printer.clone(),
                        kind: "host".into(),
                    }),
                    authorized_groups: Default::default(),
                }],
                source_posture_checks: None,
            }),
        );
        cr.spec.resources.pop();
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::ResourceInUse);
        let message = outcome.ready.unwrap_err().message;
        assert!(
            message.contains(r#""printer""#) && message.contains(r#""print""#),
            "{message}"
        );
        assert!(world.gateway.object(&printer).is_some());
        let kept: Vec<NamedId> =
            serde_json::from_value(outcome.status["resources"].clone()).unwrap();
        assert_eq!(kept.len(), 2, "still recorded");

        // Nor the whole network, its resources going with it.
        let cleanup = cr.cleanup(&world.env()).await.unwrap_err();
        assert_eq!(cleanup.reason, ReasonCode::ResourceInUse);
        assert!(
            world
                .gateway
                .object(cr.status.as_ref().unwrap().remote_id.as_ref().unwrap())
                .is_some()
        );
    }
}
