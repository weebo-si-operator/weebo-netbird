//! Single source of truth for every reason the operator surfaces. Status
//! conditions, Kubernetes Events and metrics all carry one of these
//! variants — never an ad-hoc string at the call site. Add a variant here
//! before reporting a new cause anywhere.

pub use weebo_kit_domain::{Reason, Severity};

weebo_kit_domain::reason_codes! {
    pub enum ReasonCode {
        /// `Ready: True` — the one success reason every reconciler uses.
        Reconciled,
        /// `spec.instanceRef` names no `NetbirdInstance` nor
        /// `NetbirdLocalInstance` the operator sees (or, unset, there is
        /// none to default to).
        InstanceNotFound,
        /// `spec.instanceRef` is unset and several instances could serve
        /// the object.
        InstanceAmbiguous,
        /// The instance named is out of reach: a `NetbirdLocalInstance`
        /// of another namespace that doesn't share itself with this one, or
        /// outside the namespace the operator is limited to.
        InstanceNotAllowed,
        /// `spec.instanceRef` by name now designates another instance than
        /// the one recorded in `status.instance`: not followed until
        /// `spec.instanceRef.kind` says which.
        InstanceBindingChanged,
        /// The CR's instance isn't `Ready` (unreachable, token refused,
        /// unsupported version): retried once it is.
        InstanceNotReady,
        /// The instance's `tokenSecretRef` Secret, or its key, is missing
        /// or not UTF-8.
        TokenSecretMissing,
        /// The `tokenSecretRef` Secret of a `NetbirdLocalInstance` lacks
        /// the `instance-token: "true"` label: the operator only reads a
        /// Secret that opts in.
        TokenSecretNotAllowed,
        /// The spec can't be applied as written (an invalid CIDR, `network`
        /// and `domains` together, a port with protocol `All`…). Only a
        /// change of the CR clears it.
        InvalidSpec,
        /// NetBird's version (`GET /api/instance/version`) is outside the
        /// range this operator release was tested against.
        UnsupportedNetbirdVersion,
        /// NetBird did not answer (network error, timeout, 502/503/504).
        NetbirdUnavailable,
        /// NetBird refused the instance's token (401/403).
        TokenRejected,
        /// NetBird's API rate limit answered 429: retried with a backoff.
        RateLimited,
        /// NetBird answered with an unexpected error (or refused a write
        /// with 400/422: its message says why).
        RemoteError,
        /// NetBird already holds an object of that name where names are
        /// unique (a group, a nameserver group): never adopted by name.
        /// Refused at admission when another `NetbirdGroup` on the same
        /// NetBird server gives that name.
        NetbirdObjectAlreadyExists,
        /// The importer was asked to bind this CR to a remote object (or a
        /// Vault path) another CR already owns.
        RemoteObjectClaimed,
        /// Another `NetbirdAccountSettings`, older, already drives this
        /// instance's account: only the oldest applies.
        AccountSettingsConflict,
        /// No `NetbirdNamespacePolicy` rule allows this kind in this
        /// namespace.
        NamespaceNotAllowed,
        /// A `NetbirdNamespacePolicy` allows the kind in this namespace, but
        /// not with one of the groups the CR puts peers or resources into
        /// (`autoGroups`, `peerGroups`, `groups`, `destinations`…, D7), or
        /// not with the single peer a route or router names (`peer`,
        /// `allowedPeers`).
        GroupNotAllowed,
        /// A `{external: <name>}` group reference names no NetBird group
        /// (yet: groups propagated from JWT appear at the first login).
        /// Retried.
        GroupNotFound,
        /// A `{external: <name>}` group reference names several NetBird
        /// groups (NetBird refuses a duplicate name at creation only, not
        /// on a rename).
        GroupAmbiguous,
        /// The finalizer can't delete a group NetBird still uses (a route,
        /// a policy, a setup key…): retried until it is released.
        GroupInUse,
        /// A network resource a NetBird policy still names as its
        /// `sourceResource` or `destinationResource`: not deleted (NetBird
        /// would delete it and leave the rule pointing at nothing), kept in
        /// `status.resources` and retried until no policy uses it. The
        /// webhook refuses a `NetbirdNetwork` update removing a resource a
        /// `NetbirdPolicy` of its namespace names.
        ResourceInUse,
        /// A `peer` reference names no NetBird peer.
        PeerNotFound,
        /// A `peer` reference names several NetBird peers.
        PeerAmbiguous,
        /// A `peer` reference now names another NetBird peer than the one
        /// recorded in `status.peers` (the peer was removed and a new
        /// device took its name): the route or router is not switched to
        /// it unless the CR carries
        /// `netbird.weebo.io/allow-disruptive-update: "true"`.
        PeerChanged,
        /// A creation got no answer (network error, timeout) and NetBird
        /// now holds an object of that name no CR records — most likely the
        /// one this attempt created. It is never adopted by name: import it
        /// (`import-pending`) or delete it, else the next pass creates
        /// another.
        CreateUnconfirmed,
        /// NetBird holds another policy with this policy's name (names
        /// aren't unique there: a policy made in the dashboard, or by
        /// another CR on the same server). Advisory: `Ready` stays `True`
        /// and the CR keeps syncing its own policy, by id. Refused at
        /// admission when the other one is a `NetbirdPolicy` on the same
        /// NetBird server.
        PolicyNameShared,
        /// A `sourcePostureChecks` entry names no NetBird posture check (or,
        /// renamed in NetBird, several). Retried.
        PostureCheckNotFound,
        /// A referenced CR (`NetbirdGroup`, `NetbirdNetwork`, a `Secret`) is
        /// missing or not `Ready` yet, or bound to another instance.
        ReferenceNotReady,
        /// The change needs the remote object recreated (a setup key's
        /// `type`, `ephemeral`, `expiresIn`, `usageLimit`,
        /// `allowExtraDnsLabels`, or un-revoking it) and the CR lacks
        /// `netbird.weebo.io/allow-disruptive-update: "true"`.
        DisruptiveUpdateRefused,
        /// A secret target couldn't be written (another owner's value, a
        /// Vault path outside `<pathPrefix>/<namespace>/` no `pathGrants`
        /// opens, Vault unreachable…).
        SecretTargetFailed,
        /// The value a target holds doesn't start with the 5 characters
        /// NetBird shows for the setup key: the target holds another key
        /// (a swapped path, an import with the wrong `remoteId`). Nothing
        /// is rotated: `rotate-secret` decides.
        SetupKeyValueMismatch,
        /// The setup key can no longer register a peer: expired (past
        /// `expiresIn`) or used up (a one-off key used, a reusable key at
        /// its `usageLimit`). Advisory: the key still matches the spec, so
        /// `Ready` stays `True`; annotate `rotate-secret` to issue a new one.
        SetupKeyUnusable,
        /// The operator's token expires in less than 14 days and its
        /// renewal failed (or is disabled). Advisory.
        TokenExpiringSoon,
        /// The token is due for renewal but the operator won't renew it:
        /// it can't tell its own token among the service user's (no
        /// recorded id and several used at once: give the operator a
        /// service user of its own), NetBird reports no readable expiry,
        /// or another controller manages the token Secret (ownerReferences,
        /// a foreign `app.kubernetes.io/managed-by`, Argo CD or Flux
        /// tracking) or put the old value back. Nothing is created nor
        /// deleted. Advisory.
        TokenRotationRefused,
        /// The instance's `url` is plain `http://`, or `tls.insecureSkipVerify`
        /// is on, for a host outside the cluster (not `localhost`, a bare
        /// name, `*.svc` nor `*.svc.cluster.local`): the token crosses the
        /// network unprotected. Advisory.
        InsecureConnection,
        /// A Kubernetes API call of the operator itself failed (reading a
        /// CR or a Secret, patching a status, the finalizer) — retried.
        KubernetesApiError,
        /// The remote object was created for this CR (Event only).
        Created,
        /// Fields of the remote object no longer held their desired value
        /// (changed on the remote side) and were put back; the Event names
        /// them (Event only). Coming back on every reconcile for the same
        /// field, it is a comparison bug, not a drift.
        DriftCorrected,
        /// A new setup key was issued and written to every target: a
        /// `rotate-secret` nonce, a target that lost the value, or a
        /// disruptive update (Event only).
        SetupKeyRotated,
        /// The operator renewed its own token (Event only).
        TokenRotated,
        /// The finalizer deleted the remote object of this CR (Event only).
        Deleted,
        /// The finalizer finished — cleanup done, or the CR force-orphaned
        /// (Event only).
        Released,
        /// An update would take a CR still carrying the finalizer out of
        /// the operator's label selector (`watch.labelSelector`): refused
        /// at admission.
        LeavesWatchScope,
    }
}

impl Reason for ReasonCode {
    const SUCCESS: Self = ReasonCode::Reconciled;

    fn as_str(self) -> &'static str {
        ReasonCode::as_str(self)
    }

    fn severity(self) -> Severity {
        ReasonCode::severity(self)
    }
}

impl ReasonCode {
    /// Advisory codes don't block `Ready` (and count as `success` in the
    /// reconcile metrics); every failure cause is blocking.
    pub const fn severity(self) -> Severity {
        match self {
            ReasonCode::Reconciled
            | ReasonCode::TokenExpiringSoon
            | ReasonCode::SetupKeyUnusable
            | ReasonCode::PolicyNameShared
            | ReasonCode::TokenRotationRefused
            | ReasonCode::InsecureConnection
            | ReasonCode::Created
            | ReasonCode::DriftCorrected
            | ReasonCode::SetupKeyRotated
            | ReasonCode::TokenRotated
            | ReasonCode::Deleted
            | ReasonCode::Released => Severity::Advisory,
            _ => Severity::Blocking,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_pascal_case() {
        weebo_kit_domain::reason::assert_pascal_case(ReasonCode::ALL);
    }

    #[test]
    fn only_success_lifecycle_events_and_the_warnings_are_advisory() {
        let advisory: Vec<_> = ReasonCode::ALL
            .iter()
            .filter(|c| c.severity() == Severity::Advisory)
            .collect();
        let expected = [
            ReasonCode::Reconciled,
            ReasonCode::TokenExpiringSoon,
            ReasonCode::SetupKeyUnusable,
            ReasonCode::PolicyNameShared,
            ReasonCode::TokenRotationRefused,
            ReasonCode::InsecureConnection,
            ReasonCode::Created,
            ReasonCode::DriftCorrected,
            ReasonCode::SetupKeyRotated,
            ReasonCode::TokenRotated,
            ReasonCode::Deleted,
            ReasonCode::Released,
        ];
        assert_eq!(advisory.len(), expected.len());
        assert!(expected.iter().all(|c| advisory.contains(&c)));
    }
}
