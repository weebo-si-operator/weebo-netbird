//! The namespaced single-object kinds: `NetbirdPolicy` (rules embedded,
//! D8), `NetbirdRoute`, `NetbirdNameserverGroup`. Each: spec check, the
//! instance gate, the namespace policy (D7), group references (D4), then
//! [`sync`].

use api::common::PostureCheckRef;
use api::nameserver_group::NetbirdNameserverGroup;
use api::policy::{NetbirdPolicy, NetworkResourceRef, RuleAction, RuleProtocol};
use api::route::NetbirdRoute;
use domain::Failure;
use domain::allow_list;
use domain::error::ReasonCode;
use domain::model::{
    Action, Kind, Nameserver, NameserverGroup, Object, Policy, PolicyRule, Protocol, ResourceRef,
    Route, canonical_cidr, canonical_domain, canonical_ip,
};

use super::admission::{
    check_nameserver_group, check_policy, check_route, groups_of_policy, groups_of_route,
    peers_of_route,
};
use crate::ports::Named;

use super::{
    Env, Groups, Outcome, Peers, Reconcile, cleanup_one, cluster_failure, enforce, instance_ready,
    invalid, namespace_of, outcome_of, policy_names, recorded_id, sync_own,
};

async fn resource(
    env: &Env<'_>,
    namespace: &str,
    r: &NetworkResourceRef,
) -> Result<ResourceRef, Failure> {
    let not_ready = |why: String| Failure::new(ReasonCode::ReferenceNotReady, why);
    let state = env
        .cluster
        .network(namespace, &r.network)
        .await
        .map_err(cluster_failure)?
        .ok_or_else(|| not_ready(format!("NetbirdNetwork {:?} not found", r.network)))?;
    if !state.ready || state.instance.as_ref().is_some_and(|i| i != env.instance) {
        return Err(not_ready(format!(
            "NetbirdNetwork {:?} is not Ready on {}",
            r.network, env.instance
        )));
    }
    state.resources.get(&r.resource).cloned().ok_or_else(|| {
        not_ready(format!(
            "NetbirdNetwork {:?} has no resource {:?}",
            r.network, r.resource
        ))
    })
}

async fn desired_policy(
    cr: &NetbirdPolicy,
    env: &Env<'_>,
    namespace: &str,
) -> Result<Policy, Failure> {
    let mut groups = Groups::new(env);
    let mut rules = Vec::with_capacity(cr.spec.rules.len());
    for r in &cr.spec.rules {
        let source_resource = match &r.source_resource {
            Some(s) => Some(resource(env, namespace, s).await?),
            None => None,
        };
        let destination_resource = match &r.destination_resource {
            Some(d) => Some(resource(env, namespace, d).await?),
            None => None,
        };
        let mut authorized_groups = std::collections::BTreeMap::new();
        for a in &r.authorized_groups {
            authorized_groups.insert(groups.id(&a.group).await?, a.local_users.clone());
        }
        rules.push(PolicyRule {
            name: r.name.clone(),
            description: r.description.clone(),
            enabled: r.enabled,
            action: match r.action {
                RuleAction::Accept => Action::Accept,
                RuleAction::Drop => Action::Drop,
            },
            bidirectional: r.bidirectional,
            protocol: match r.protocol {
                RuleProtocol::All => Protocol::All,
                RuleProtocol::Tcp => Protocol::Tcp,
                RuleProtocol::Udp => Protocol::Udp,
                RuleProtocol::Icmp => Protocol::Icmp,
                RuleProtocol::NetbirdSsh => Protocol::NetbirdSsh,
            },
            ports: r.ports.clone(),
            port_ranges: r.port_ranges.iter().map(|p| (p.start, p.end)).collect(),
            sources: groups.ids(&r.sources).await?,
            destinations: groups.ids(&r.destinations).await?,
            source_resource,
            destination_resource,
            authorized_groups,
        });
    }
    let source_posture_checks = match &cr.spec.source_posture_checks {
        Some(refs) => Some(posture_check_ids(env, refs).await?),
        None => None,
    };
    Ok(Policy {
        name: cr.remote_name(),
        description: cr.spec.description.clone(),
        enabled: cr.spec.enabled,
        rules,
        source_posture_checks,
    })
}

/// Posture checks by their NetBird name (the list read once, not at all
/// for none).
async fn posture_check_ids(
    env: &Env<'_>,
    refs: &[PostureCheckRef],
) -> Result<Vec<String>, Failure> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let remote = env.gateway.posture_checks().await?;
    refs.iter()
        .map(|r| {
            let matching: Vec<&Named> = remote.iter().filter(|c| c.name == r.external).collect();
            match matching.as_slice() {
                [one] => Ok(one.id.clone()),
                found => Err(Failure::new(
                    ReasonCode::PostureCheckNotFound,
                    format!(
                        "NetBird has {} posture checks named {:?}, not one",
                        found.len(),
                        r.external
                    ),
                )),
            }
        })
        .collect()
}

#[async_trait::async_trait]
impl Reconcile for NetbirdPolicy {
    const KIND: &'static str = "NetbirdPolicy";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let namespace = namespace_of(&self.metadata);
        let name = self.remote_name();
        let result = async {
            check_policy(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let groups = policy_names(groups_of_policy(&self.spec));
            enforce(
                env.policies,
                Some(env.instance),
                namespace,
                allow_list::Kind::Policy,
                (&groups, &[]),
            )
            .await?;
            let desired = desired_policy(self, env, namespace).await?;
            let synced = sync_own(
                env,
                &Kind::Policy,
                recorded_id(self.status.as_ref()),
                &Object::Policy(desired),
            )
            .await?;
            let others: Vec<String> = (env.gateway.named(&Kind::Policy).await?)
                .into_iter()
                .filter(|p| p.name == name && p.id != synced.id)
                .map(|p| p.id)
                .collect();
            Ok((synced, others))
        }
        .await;
        match result {
            Ok((synced, others)) => {
                let outcome = outcome_of(&Kind::Policy, &name, Ok(synced));
                if others.is_empty() {
                    return outcome;
                }
                outcome.advisory(
                    ReasonCode::PolicyNameShared,
                    format!(
                        "NetBird holds other policies named {name:?} ({}): rename one \
                         (displayName), or import or delete the other",
                        others.join(", ")
                    ),
                )
            }
            Err(f) => outcome_of(&Kind::Policy, &name, Err(f)),
        }
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        cleanup_one(
            env,
            &Kind::Policy,
            self.spec.deletion_policy,
            recorded_id(self.status.as_ref()),
        )
        .await
    }
}

#[async_trait::async_trait]
impl Reconcile for NetbirdRoute {
    const KIND: &'static str = "NetbirdRoute";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let namespace = namespace_of(&self.metadata);
        let network_id = self.network_id();
        let result = async {
            check_route(&self.spec, &network_id).map_err(invalid)?;
            instance_ready(env).await?;
            let groups = policy_names(groups_of_route(&self.spec));
            enforce(
                env.policies,
                Some(env.instance),
                namespace,
                allow_list::Kind::Route,
                (&groups, &peers_of_route(&self.spec)),
            )
            .await?;
            let s = &self.spec;
            let mut g = Groups::new(env);
            let mut peers = Peers::new(env, self.status.as_ref(), &self.metadata);
            let peer = match &s.peer {
                Some(name) => peers.id(name).await?,
                None => String::new(),
            };
            let desired = Route {
                description: s.description.clone(),
                network_id: network_id.clone(),
                enabled: s.enabled,
                peer,
                peer_groups: g.ids(&s.peer_groups).await?,
                network: s.network.as_deref().map(canonical_cidr).unwrap_or_default(),
                domains: s.domains.iter().map(|d| canonical_domain(d)).collect(),
                metric: s.metric,
                masquerade: s.masquerade,
                groups: g.ids(&s.groups).await?,
                access_control_groups: g.ids(&s.access_control_groups).await?,
                keep_route: s.keep_route,
                skip_auto_apply: s.skip_auto_apply,
            };
            sync_own(
                env,
                &Kind::Route,
                recorded_id(self.status.as_ref()),
                &Object::Route(desired),
            )
            .await
            .map(|synced| (synced, peers.status()))
        }
        .await;
        match result {
            Ok((synced, peers)) => {
                outcome_of(&Kind::Route, &network_id, Ok(synced)).field("peers", peers)
            }
            Err(f) => outcome_of(&Kind::Route, &network_id, Err(f)),
        }
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        cleanup_one(
            env,
            &Kind::Route,
            self.spec.deletion_policy,
            recorded_id(self.status.as_ref()),
        )
        .await
    }
}

#[async_trait::async_trait]
impl Reconcile for NetbirdNameserverGroup {
    const KIND: &'static str = "NetbirdNameserverGroup";

    fn instance_ref(&self) -> Option<&api::common::InstanceRef> {
        self.spec.instance_ref.as_ref()
    }

    async fn reconcile(&self, env: &Env<'_>) -> Outcome {
        let namespace = namespace_of(&self.metadata);
        let name = self.remote_name();
        let result = async {
            check_nameserver_group(&self.spec).map_err(invalid)?;
            instance_ready(env).await?;
            let s = &self.spec;
            let groups = policy_names(&s.groups);
            enforce(
                env.policies,
                Some(env.instance),
                namespace,
                allow_list::Kind::NameserverGroup,
                (&groups, &[]),
            )
            .await?;
            let desired = NameserverGroup {
                name: name.clone(),
                description: s.description.clone(),
                nameservers: s
                    .nameservers
                    .iter()
                    .map(|n| Nameserver {
                        ip: canonical_ip(&n.ip),
                        port: n.port,
                    })
                    .collect(),
                enabled: s.enabled,
                groups: Groups::new(env).ids(&s.groups).await?,
                primary: s.primary,
                domains: s.domains.iter().map(|d| canonical_domain(d)).collect(),
                search_domains_enabled: s.search_domains_enabled,
            };
            sync_own(
                env,
                &Kind::NameserverGroup,
                recorded_id(self.status.as_ref()),
                &Object::NameserverGroup(desired),
            )
            .await
        }
        .await;
        outcome_of(&Kind::NameserverGroup, &name, result)
    }

    async fn cleanup(&self, env: &Env<'_>) -> Result<Option<String>, Failure> {
        cleanup_one(
            env,
            &Kind::NameserverGroup,
            self.spec.deletion_policy,
            recorded_id(self.status.as_ref()),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{World, nameserver_group, policy, route};
    use api::namespace_policy::NamespaceRule;

    fn s3_policy(peers: Option<&[&str]>) -> Vec<Vec<NamespaceRule>> {
        vec![vec![NamespaceRule {
            namespaces: vec!["vpn".into()],
            allowed_kinds: vec![
                api::namespace_policy::NamespacedKind::NetbirdRoute,
                api::namespace_policy::NamespacedKind::NetbirdPolicy,
            ],
            allowed_groups: Some(vec!["rift-s3".into()]),
            allowed_peers: peers.map(|p| p.iter().map(|p| p.to_string()).collect()),
            effect: Default::default(),
        }]]
    }

    #[tokio::test]
    async fn a_named_peer_needs_the_policy() {
        let world = World::default();
        world.cluster.add_group("rift-s3", "g-s3");
        world.gateway.add_peer("p1", "prod-gateway");
        world.cluster.set_policies(s3_policy(None));
        let cr = route(
            "lan",
            serde_json::json!({"network": "10.0.0.0/24", "peer": "prod-gateway",
                "groups": [{"name": "rift-s3"}]}),
        );
        assert_eq!(
            cr.reconcile(&world.env()).await.reason(),
            ReasonCode::GroupNotAllowed
        );
        world.cluster.set_policies(s3_policy(Some(&["prod-*"])));
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
    }

    #[tokio::test]
    async fn a_bidirectional_rule_checks_its_sources() {
        let world = World::default();
        world.cluster.add_group("rift-s3", "g-s3");
        world.cluster.set_policies(s3_policy(None));
        let spec = |bidirectional: bool| {
            serde_json::json!({"rules": [{
                "name": "r", "bidirectional": bidirectional,
                "sources": [{"external": "weebo_admin"}],
                "destinations": [{"name": "rift-s3"}]
            }]})
        };
        assert_eq!(
            policy("p", spec(true))
                .reconcile(&world.env())
                .await
                .reason(),
            ReasonCode::GroupNotAllowed
        );
        let outcome = policy("p", spec(false)).reconcile(&world.env()).await;
        assert_ne!(outcome.reason(), ReasonCode::GroupNotAllowed);
    }

    #[tokio::test]
    async fn a_policy_resolves_groups_and_resources() {
        let world = World::default();
        world.cluster.add_group("devs", "g-devs");
        world
            .cluster
            .add_network("vpn", "home", &[("nas", "r-nas", "host")]);
        world.gateway.seed(
            Kind::Group,
            Object::Group(domain::model::Group { name: "All".into() }),
        );
        let cr = policy(
            "ssh",
            serde_json::json!({"rules": [{
                "name": "ssh", "bidirectional": false, "protocol": "Tcp", "ports": ["22"],
                "sources": [{"external": "All"}],
                "destinationResource": {"network": "home", "resource": "nas"}
            }]}),
        );
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let Some(Object::Policy(p)) = world.gateway.object(outcome.remote_id.as_deref().unwrap())
        else {
            panic!("no policy");
        };
        assert_eq!(p.rules[0].sources, ["1"]);
        assert_eq!(
            p.rules[0].destination_resource.as_ref().unwrap().id,
            "r-nas"
        );
    }

    #[tokio::test]
    async fn the_namespace_policy_bounds_kinds_and_groups() {
        let world = World::default();
        world.cluster.add_group("exit", "g-exit");
        world.cluster.add_group("all", "g-all");
        world.gateway.add_peer("p1", "gw");
        let rule: NamespaceRule = serde_json::from_value(serde_json::json!({
            "namespaces": ["vpn"], "allowedKinds": ["NetbirdRoute"], "allowedGroups": ["exit", "all"],
            "allowedPeers": ["gw"]
        }))
        .unwrap();
        world.cluster.set_policies(vec![vec![rule]]);
        let ok = route(
            "exit",
            serde_json::json!({
                "network": "0.0.0.0/0", "peer": "gw", "groups": [{"name": "all"}]
            }),
        );
        let outcome = ok.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let other_group = route(
            "lan",
            serde_json::json!({
                "network": "10.0.0.0/8", "peer": "gw", "groups": [{"external": "admins"}]
            }),
        );
        assert_eq!(
            other_group.reconcile(&world.env()).await.reason(),
            ReasonCode::GroupNotAllowed
        );
        let other_kind = nameserver_group(
            "dns",
            serde_json::json!({
                "nameservers": [{"ip": "1.1.1.1"}], "primary": true, "groups": [{"name": "all"}]
            }),
        );
        assert_eq!(
            other_kind.reconcile(&world.env()).await.reason(),
            ReasonCode::NamespaceNotAllowed
        );
    }

    #[tokio::test]
    async fn a_policy_sharing_its_name_stays_ready_with_an_advisory() {
        let world = World::default();
        world.gateway.seed(
            Kind::Group,
            Object::Group(domain::model::Group { name: "All".into() }),
        );
        let spec = serde_json::json!({"displayName": "ops", "rules": [{
            "name": "r", "bidirectional": false,
            "sources": [{"external": "All"}], "destinations": [{"external": "All"}]
        }]});
        let outcome = policy("p", spec.clone()).reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert!(outcome.advisories.is_empty(), "{:?}", outcome.advisories);
        let own = outcome.remote_id.unwrap();

        // A policy of that name made in the dashboard.
        let Some(Object::Policy(made)) = world.gateway.object(&own) else {
            panic!("no policy");
        };
        let other = world.gateway.seed(Kind::Policy, Object::Policy(made));
        let mut cr = policy("p", spec);
        cr.status = Some(api::status::Status {
            remote_id: Some(own),
            ..Default::default()
        });
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert_eq!(outcome.advisories.len(), 1);
        assert_eq!(outcome.advisories[0].reason, ReasonCode::PolicyNameShared);
        assert!(
            outcome.advisories[0].message.contains(&other),
            "{}",
            outcome.advisories[0].message
        );
        assert!(outcome.write.is_none());
    }

    #[tokio::test]
    async fn posture_checks_resolve_by_name_and_are_owned_only_when_set() {
        let world = World::default();
        world.gateway.seed(
            Kind::Group,
            Object::Group(domain::model::Group { name: "All".into() }),
        );
        world.gateway.add_posture_check("pc1", "min-version");
        let spec = |checks: serde_json::Value| {
            let mut spec = serde_json::json!({"rules": [{
                "name": "r", "bidirectional": false,
                "sources": [{"external": "All"}], "destinations": [{"external": "All"}]
            }]});
            if !checks.is_null() {
                spec["sourcePostureChecks"] = checks;
            }
            spec
        };
        let outcome = policy("p", spec(serde_json::json!([{"external": "min-version"}])))
            .reconcile(&world.env())
            .await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let id = outcome.remote_id.unwrap();
        let checks = || match world.gateway.object(&id) {
            Some(Object::Policy(p)) => p.source_posture_checks,
            _ => panic!("no policy"),
        };
        assert_eq!(checks(), Some(vec!["pc1".to_string()]));

        let with_status = |spec| {
            let mut cr = policy("p", spec);
            cr.status = Some(api::status::Status {
                remote_id: Some(id.clone()),
                ..Default::default()
            });
            cr
        };
        // Unset: NetBird's kept, nothing written.
        world.gateway.clear_writes();
        let outcome = with_status(spec(serde_json::Value::Null))
            .reconcile(&world.env())
            .await;
        assert_eq!(outcome.reason(), ReasonCode::Reconciled);
        assert!(world.gateway.writes().is_empty());
        // Set to none: removed.
        let outcome = with_status(spec(serde_json::json!([])))
            .reconcile(&world.env())
            .await;
        assert_eq!(outcome.drift.fields(), ["sourcePostureChecks"]);
        assert_eq!(checks(), Some(vec![]));

        let e = with_status(spec(serde_json::json!([{"external": "absent"}])))
            .reconcile(&world.env())
            .await;
        assert_eq!(e.reason(), ReasonCode::PostureCheckNotFound);
        assert!(
            e.ready.unwrap_err().message.contains("\"absent\""),
            "the message names it"
        );
    }

    fn route_policy() -> Vec<Vec<NamespaceRule>> {
        vec![vec![
            serde_json::from_value(serde_json::json!({
                "namespaces": ["vpn"], "allowedKinds": ["NetbirdRoute", "NetbirdNameserverGroup"],
                "allowedGroups": ["all"], "allowedPeers": ["gw"]
            }))
            .unwrap(),
        ]]
    }

    #[tokio::test]
    async fn non_canonical_values_are_sent_canonical_and_stay_in_sync() {
        let world = World::default();
        world.cluster.add_group("all", "g-all");
        world.gateway.add_peer("p1", "gw");
        world.cluster.set_policies(route_policy());
        let mut cr = route(
            "lan",
            serde_json::json!({
                "network": "10.0.0.5/24", "peer": "gw", "groups": [{"name": "all"}]
            }),
        );
        let outcome = cr.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let id = outcome.remote_id.clone().unwrap();
        let Some(Object::Route(r)) = world.gateway.object(&id) else {
            panic!("no route");
        };
        assert_eq!(r.network, "10.0.0.0/24");
        assert_eq!(
            outcome.status["peers"],
            serde_json::json!([{"name": "gw", "id": "p1"}])
        );
        cr.status = Some(api::status::Status {
            remote_id: Some(id),
            ..Default::default()
        });
        assert!(cr.reconcile(&world.env()).await.write.is_none());

        let ns = nameserver_group(
            "dns",
            serde_json::json!({
                "nameservers": [{"ip": "2001:DB8:0::53"}], "domains": ["Corp.Example."],
                "groups": [{"name": "all"}]
            }),
        );
        let outcome = ns.reconcile(&world.env()).await;
        assert_eq!(
            outcome.reason(),
            ReasonCode::Reconciled,
            "{:?}",
            outcome.ready
        );
        let Some(Object::NameserverGroup(n)) =
            world.gateway.object(outcome.remote_id.as_deref().unwrap())
        else {
            panic!("no nameserver group");
        };
        assert_eq!(n.domains, ["corp.example"]);
        assert_eq!(n.nameservers[0].ip, "2001:db8::53");
    }
}
