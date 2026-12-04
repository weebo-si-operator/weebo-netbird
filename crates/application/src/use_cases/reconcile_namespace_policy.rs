//! A `NetbirdNamespacePolicy` has no remote object: it is ready once its
//! rules are usable. A rule with no namespace or no kind can never match,
//! which is almost certainly a mistake worth surfacing.

use api::namespace_policy::NetbirdNamespacePolicySpec;
use domain::Failure;
use domain::error::ReasonCode;

use crate::use_cases::Outcome;

pub fn reconcile_namespace_policy(spec: &NetbirdNamespacePolicySpec) -> Outcome {
    for (i, rule) in spec.rules.iter().enumerate() {
        if rule.namespaces.is_empty() || rule.allowed_kinds.is_empty() {
            return Outcome::failed(Failure::new(
                ReasonCode::InvalidSpec,
                format!("spec.rules[{i}] has no namespaces or no allowedKinds and can never match"),
            ));
        }
    }
    Outcome::synced(None, format!("{} rule(s) in force", spec.rules.len()))
}

#[cfg(test)]
mod tests {
    use api::namespace_policy::{Effect, NamespaceRule, NamespacedKind};

    use super::*;

    fn rule(namespaces: &[&str], kinds: &[NamespacedKind]) -> NamespaceRule {
        NamespaceRule {
            namespaces: namespaces.iter().map(|n| n.to_string()).collect(),
            allowed_kinds: kinds.to_vec(),
            allowed_groups: None,
            allowed_peers: None,
            effect: Effect::Allow,
        }
    }

    #[test]
    fn a_rule_that_can_never_match_is_invalid() {
        let ok = NetbirdNamespacePolicySpec {
            rules: vec![rule(&["s3"], &[NamespacedKind::NetbirdSetupKey])],
        };
        assert_eq!(
            reconcile_namespace_policy(&ok).ready,
            Ok("1 rule(s) in force".to_string())
        );
        let bad = NetbirdNamespacePolicySpec {
            rules: vec![rule(&["s3"], &[])],
        };
        assert_eq!(
            reconcile_namespace_policy(&bad).reason(),
            ReasonCode::InvalidSpec
        );
    }
}
