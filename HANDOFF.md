# weebo-netbird — handoff (RFC 0010, phase 0 + v0.1.0 scope)

State on 2026-12-04. Local commits only: no remote, no tag, no release.
Design: weebo-operator-kit `docs/rfc-0010-netbird.md`. Spike findings:
`docs/spike.md`.

## What exists

Generated from weebo-operator-kit v0.35.0 `templates/operator`
(`task template:render`, outside the kit tree), then the template's
generic `NetbirdObject` replaced by the v0.1 kinds.

| CRD | Scope | State |
| --- | --- | --- |
| `NetbirdInstance` | cluster | external server: `url`, `tokenSecretRef`, `tls`, `secretStore`, `tokenRotation` (D11: `serviceUser`, `renewBefore`, `enabled`); status `version`, `token` |
| `NetbirdLocalInstance` | namespaced | same, Kubernetes Secrets only, token Secret needs the consent label |
| `NetbirdNamespacePolicy` | cluster | namespaces × kinds × groups, `effect` (D7) |
| `NetbirdGroup` | cluster | name, drift, rename guard (D3/D4) |
| `NetbirdAccountSettings` | cluster | one per instance, oldest wins (`AccountSettingsConflict`); DNS disabled-management groups; no delete |
| `NetbirdIdentityProvider` | cluster | OIDC IdP; secret from a Secret, tracked by SHA-256 (`clientSecretHash`) |
| `NetbirdSetupKey` | namespaced | `secretTargets` (Kubernetes/Vault, per-target `key`, default `NB_SETUP_KEY`), rotation by nonce, D26 re-issue on lost target, D27 prefix check |
| `NetbirdPolicy` | namespaced | rules, groups or network resources as source/destination, ports, SSH |
| `NetbirdRoute` | namespaced | network or domains, peer or peer groups |
| `NetbirdNameserverGroup` | namespaced | 1–3 nameservers, primary or domains |
| `NetbirdNetwork` | namespaced | network + resources + routers, matched by name |

All kinds: `deletionPolicy` (`Delete`/`Orphan`), finalizer,
`import-pending`, `Ready` + advisories, `remoteId`, `instance`.

### Crates

- `netbird-client`: typed reqwest/rustls client, `Authorization: Token`,
  unknown fields kept in a flattened `rest` (D9).
- `domain`: reason codes, `model` (owned fields per kind, drift,
  `host_cidr`), `validate`, `allow_list`, `token`, `version`.
- `api`: the eleven CRDs.
- `application`: ports (`RemoteGateway`, `GatewayFactory`,
  `ClusterReader`, `SecretValues`), one use case per kind, `admission`
  (spec checks, groups per kind), `test_support` fakes.
- `adapters-outbound`: `NetbirdGateway` (error mapping, read-modify-PUT),
  `NetbirdGatewayFactory`, `KubeClusterReader`, `NetbirdSecretStoreFactory`.
- `adapters-inbound`: generic `kinds::run::<K>` controller, instance and
  namespace-policy controllers, webhook.
- `operator`: wiring. `crdgen`, `testkit` from the template.

### Tests (all green)

- `task lint`, `task test`, `task test:all`, `task audit`.
- Unit: domain 19, application 20, api 6, netbird-client 9, inbound 2.
- Contract (wiremock): 13. Envtest: `setup_key_controller` 1,
  `watch_scope` 2.
- `task test:live-netbird`: 2 ignored tests against a real 0.84.1 under
  podman (service-user PAT renewal; CRUD of every v0.1 kind but the
  IdP, whose issuer must be reachable: checked by hand in the spike).

## Verified live (0.84.1)

See `docs/spike.md`: bootstrap, service-user PAT renewal, D9 full-replace,
D27 masked prefix, rate-limit answer, each kind's CRUD.

## Deviations from the RFC

- **D10**: a setup key's `PUT` applies only `revoked`/`autoGroups`, and
  un-revoking is refused: every other change (and un-revoke) issues a new
  key, behind `allow-disruptive-update` (`DisruptiveUpdateRefused`). The
  old key is **deleted**, not revoked.
- **D3/D4**: NetBird accepts a rename onto a taken group name; the
  reconcile refuses it (`NetbirdObjectAlreadyExists`).
- Reason codes added: `GroupNotAllowed` (split from
  `NamespaceNotAllowed`), `GroupAmbiguous`, `GroupInUse`,
  `DisruptiveUpdateRefused`, `SecretTargetFailed`,
  `SetupKeyValueMismatch`, `SetupKeyRotated`, `TokenRotated`,
  `InstanceNotReady`.
- Per-target `key` on setup-key targets: a wrapper around the kit's
  `SecretTarget` (it has no key field).
- `sourcePostureChecks` not in v0.1 (remote ones kept on write).
- Q1: `server.auth.owner` can't replace `/api/setup`. Q2: `429` without
  `Retry-After`; IdP secret never read back.

## Open points

- **Kit suggestion**: D27 reads the stored value back, but the kit's
  `SecretStore` has no read: the operator has its own `SecretValues` port
  (K8s Secret gated by managed-by label + owner annotation; Vault via
  `owner_of`/`read_path`). A `read` on the kit's store would remove it.
- A Vault write of one key replaces the other keys at a shared path.
- Shortcuts (marked `shortcut:` in code): the cluster reader reads the API
  on every call (no reflector cache) and ignores stores' `labelSelector`;
  Vault additional mounts read as absent; a partly failed rotation stays
  `SetupKeyValueMismatch` until `rotate-secret`.
- No token-expiry metric; many CRD fields lack descriptions (crdgen
  warns); no docs-pages workflow.
- Importer not written (v0.2 in the RFC plan); weebo5 import table not
  drawn (weebo5 out of bounds for this run).

## Next steps

- **v0.2.0**: importer (D14 setup-key adoption via the kit's `Adopter`,
  `RemoteObjectClaimed`), PostureCheck, DnsZone, User, ServiceUser,
  AccessToken, PeerSettings, audit trigger.
- **v0.3.0**: `NetbirdRoutingPeer`.
- **v0.4.0**: managed mode (render, keys, `/api/setup` bootstrap, adoption,
  upgrade).
