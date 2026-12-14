# weebo-netbird — handoff (RFC 0010, phase 0 + v0.1.0 scope + importer)

State on 2026-12-04. https://github.com/weebo-si-operator/weebo-netbird
(private), released **v0.1.3** (network parts recorded at once, router
names required, `ResourceInUse`, `PolicyNameShared`, `sourcePostureChecks`,
explicit `bidirectional`; v0.1.2 and v0.1.1 before it; the v0.1.0 tag was
dropped after a failed publish). v0.1.2 holds the fixes of the
production-readiness review: setup keys, token rotation, metered gateway,
canonical values, pinned peers, one server per URL, guides, e2e on kind,
perf harness. Not deployed anywhere yet (target: weebo5's `vpn`
namespace, RFC phase 1).
On weebo-operator-kit **v0.38.0** (`SecretStore::read`, Vault targets
merged into the path with `owner-keys`; since v0.38.0 an unclaimed Vault
path keeps its keys and custom metadata, and the importer's adoption
leaves a paused CR's spec alone).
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
| `NetbirdNamespacePolicy` | cluster | namespaces × kinds × groups × peers, `effect` (D7) |
| `NetbirdGroup` | cluster | name, drift, rename guard (D3/D4); a NetBird name another `NetbirdGroup` gives on the same server refused by the webhook |
| `NetbirdAccountSettings` | cluster | one per instance, oldest wins (`AccountSettingsConflict`); DNS disabled-management groups; no delete |
| `NetbirdIdentityProvider` | cluster | OIDC IdP; secret from a Secret, tracked by SHA-256 (`clientSecretHash`) |
| `NetbirdSetupKey` | namespaced | `secretTargets` (Kubernetes/Vault, per-target `key`, default `NB_SETUP_KEY`), rotation by nonce, D26 re-issue on lost target, D27 prefix check |
| `NetbirdPolicy` | namespaced | rules (`bidirectional` required), groups or one network resource per side, ports, SSH; `sourcePostureChecks` by NetBird name (absent: NetBird's kept); a NetBird name shared with another policy: advisory `PolicyNameShared`, refused by the webhook against another `NetbirdPolicy` on the same server |
| `NetbirdRoute` | namespaced | network or domains, peer or peer groups |
| `NetbirdNameserverGroup` | namespaced | 1–3 nameservers, primary or domains |
| `NetbirdNetwork` | namespaced | network + resources + routers, matched by name (router `name` required since 0.1.3); parts recorded in the status as soon as created or deleted |

All kinds: `deletionPolicy` (`Delete`/`Orphan`), finalizer,
`import-pending`, `Ready` + advisories, `remoteId`, `instance`.

### Crates

- `netbird-client`: typed reqwest/rustls client, `Authorization: Token`,
  unknown fields kept in a flattened `rest` (D9).
- `domain`: reason codes, `model` (owned fields per kind, drift,
  `host_cidr`), `validate`, `allow_list`, `token`, `version`.
- `api`: the eleven CRDs.
- `application`: ports (`RemoteGateway`, `GatewayFactory`,
  `ClusterReader`), one use case per kind, `admission` (spec checks,
  groups per kind), `import` (the importer's adoption plan), `test_support`
  fakes. Stored values are read back through the kit's `SecretStore::read`.
- `adapters-outbound`: `NetbirdGateway` (error mapping, read-modify-PUT),
  `NetbirdGatewayFactory`, `KubeClusterReader`, `NetbirdSecretStoreFactory`;
  `MeteredGateway` wraps every gateway: `weebo_netbird_netbird_requests_total
  {operation,result}` (alert `WeeboNetbirdNetbirdApiErrors`), at most
  `WEEBO_NETBIRD_MAX_INFLIGHT` (chart `netbirdMaxInflight`, 8) calls per
  NetBird server, a `429` (no `Retry-After`) pausing that server's calls and
  retried after 1, 2, 4 s.
- `adapters-inbound`: generic `kinds::run::<K>` controller, instance and
  namespace-policy controllers, webhook.
- `operator`: wiring; `tests/perf.rs` (`task perf`, weebo-kit-perf): the
  release binary against envtest and a wiremock NetBird, 100 groups, setup
  keys and policies each created, idled, changed and deleted, checked
  against the kit's small-cluster budget; the report is
  `docs/perf/weebo-netbird.json` (refreshed weekly by `perf.yml`).
  `crdgen`, `testkit` from the template.
- `importer`: `weebo-netbird-importer` (in both images, next to the
  operator), see below.

## Importer (D14, D27, the kit's "never adopt by name")

A CR is written paused, `netbird.weebo.io/import-pending: "<NetBird id>"`
(the annotation carries the id; the kit's `Adopter` then seeds
`status.remoteId`, as forgejo's importer seeds `forgejoId`). A run takes
every paused CR, kinds in dependency order (groups, account settings, IdP,
setup keys, networks, nameserver groups, routes, policies):

1. the object exists (`account()` id for `NetbirdAccountSettings`);
2. `ClusterReader::claimants`: no other CR records that id on the instance
   (`RemoteObjectClaimed`);
3. setup keys: each target `look`ed (K8s Secret / Vault metadata+data):
   foreign owner → refused, value prefix ≠ NetBird's masked prefix →
   `SetupKeyValueMismatch`, no value → refused unless `--rotate` (D26);
4. the CR's own reconcile runs against a dry-run gateway/store (reads go
   through, writes are recorded): its writes/drift are reported, a setup
   key it would re-issue (D10 immutable fields) is refused. References to
   groups/networks accepted earlier in the run resolve to their ids, the
   instance counts as ready;
5. unless `--dry-run`: free targets claimed (K8s: managed-by label + owner
   annotation, resourceVersion-guarded; Vault: `set_owner(path, (id,
   {key}))`, read back), then `Adopter::adopt` (SSA of name/namespace/spec,
   status seeded with `remoteId`, `instance`, network `resources`/`routers`,
   setup key `keyExpiresIn` and the current `rotate-secret` nonce as
   `lastRotation`), annotation lifted.

Network resources are matched by name; routers (no name in NetBird) are
paired with the spec's by what they route through (peer id, or peer group
ids) when exactly one router on each side has it, the rest in NetBird's
list order, the first reconcile correcting what differs; `status.routers`
records the spec's names. Remote parts the spec doesn't name are left
unmanaged (warned). Docs: `docs/content/docs/importing.mdx`.

### Tests (all green)

- `task lint`, `task test`, `task test:all`, `task audit`, `task coverage`.
- Unit: domain 19, application 42 (12 import), api 6, netbird-client 9,
  inbound 2.
- Contract (wiremock): gateway 14, netbird-client 2, importer Vault
  targets 2. Envtest: `setup_key_controller` 2 (with the namespace policy
  controller), `watch_scope` 2, `webhook` 1 (account settings per
  instance, Vault path rules, unresolved instance left to the reconcile),
  `kube_adapters` 1 (gateway factory, secret store factory, cluster
  reader and their failure mapping), importer `adopt` 1 (dry run,
  adoption, Secret taken over, claimed id and swapped value refused).
- `task test:live-netbird`: 3 ignored tests against a real 0.84.1 under
  podman (service-user PAT renewal; CRUD of every v0.1 kind but the
  IdP, whose issuer must be reachable: checked by hand in the spike; the
  importer on envtest: objects created through the API, a setup key in a
  Secret, 7 CRs imported, then the real controllers reconcile them all to
  `Ready` with no `weebo_netbird_remote_writes_total` at all — same key
  id, same value).
  Re-run green on 2026-12-04 after the D7 peers / D10 resumable rotation
  commit (3/3).
- `task coverage`: the kit's `rust:coverage` run inside
  `scripts/live-netbird.sh` (the script runs the command it is given with
  `NETBIRD_URL`/`NETBIRD_TOKEN` exported; without them it fails up
  front). Fails under **90 %** lines (92.6 % on 2026-12-04, from 82.9 %).
  `COVERAGE_IGNORE` adds `/src/main\.rs$`: the three binaries' `main`
  (operator wiring, leader election and signal handling; the importer's
  and crdgen's argument parsing and printing) hold no logic of their own.
- Fixed on the way: `KubeClusterReader::write_secret_value` sent a merge
  patch with `force`, refused by the client: the D11 token renewal never
  stored the new PAT (it created one, then deleted it).

## Verified live (0.84.1)

0.85.1 supported since v0.3.0 (2026-12-14): `task test:live-netbird` green
on 0.84.1 and on 0.85.1 (3/3 each), no client change needed. It is the
version the live suite and the e2e run by default.

See `docs/spike.md`: bootstrap, service-user PAT renewal, D9 full-replace,
D27 masked prefix, rate-limit answer, each kind's CRUD.

## Deviations from the RFC

- **D7**: a `bidirectional` policy rule's `sources` count as groups it
  enters (traffic flows to them too). A route's or a network router's
  single `peer` is a second dimension, `allowedPeers`: an `Allow` rule
  that sets `allowedGroups` allows no named peer but those it lists.
  A `Deny` rule also matches a `{name}` group reference by the group's
  NetBird name (`displayName`): `weebo_admin` stays denied however it is
  referenced; `Allow` rules match the names they list only.
- **D10 (rotation)**: a new key is recorded (`remoteId`,
  `status.retiredKeyIds`) through `env.status` right after its creation.
  A rotation cut short once some targets hold the new key (a later target
  write or the old key's delete failed) keeps it: the next pass copies the
  new value to every target, then deletes the retired keys. When no target
  took it (Vault down, a foreign owner), it is deleted at once and the
  status put back: no live key piles up while a target can't be written.
  A recorded key read as 404 is retired too (no-op if really gone). The
  finalizer deletes retired keys too.
- Setup-key targets are recorded in `status.writtenTargets` before any
  write; a target dropped from `spec.secretTargets` has its value deleted
  (the store deletes only this CR's own value; no rotation for the kept
  targets), and the finalizer cleans every recorded target.
- An expired or used-up key (NetBird `state` `expired`/`overused`) stays
  `Ready` with the advisory `SetupKeyUnusable`.
- **D10**: a setup key's `PUT` applies only `revoked`/`autoGroups`, and
  un-revoking is refused: every other change (and un-revoke) issues a new
  key, behind `allow-disruptive-update` (`DisruptiveUpdateRefused`). The
  old key is **deleted**, not revoked.
- **D3/D4**: NetBird accepts a rename onto a taken group name; the
  reconcile refuses it (`NetbirdObjectAlreadyExists`).
- Reason codes added: `GroupNotAllowed` (split from
  `NamespaceNotAllowed`), `GroupAmbiguous`, `GroupInUse`,
  `DisruptiveUpdateRefused`, `SecretTargetFailed`,
  `SetupKeyValueMismatch`, `SetupKeyRotated`, `SetupKeyUnusable`, `TokenRotated`,
  `InstanceNotReady`, `TokenRotationRefused`, `InsecureConnection`, `PeerChanged`,
  `CreateUnconfirmed`, `ResourceInUse`, `PolicyNameShared`,
  `PostureCheckNotFound`.
- Network resources a policy names (NetBird 0.84.1 deletes them anyway and
  leaves the rule naming a gone id, `docs/spike.md`): the reconcile reads
  NetBird's policies before deleting a removed resource, and the finalizer
  before deleting the network (`ResourceInUse`, kept in `status.resources`,
  retried); the webhook refuses a `NetbirdNetwork` update dropping a
  resource recorded in its status that a `NetbirdPolicy` of the namespace
  names (`ClusterReader::network_resource_users`). shortcut: the webhook
  sees only the new object, so once such a removal slipped through (the
  policy added after it), any update of the network is refused until the
  policy lets go.
- Network resources and routers are recorded in the status (through
  `env.status`) right after each create and each delete, not only with the
  final patch.
- **D11 (token)**: without a recorded id, the token in use is the one
  stamped last only when no other token of the service user was used
  within a minute of it (a shared service user: `TokenRotationRefused`,
  nothing renewed nor deleted). Rotation is refused too when the token
  Secret has an owner, a foreign `managed-by` (Helm included), Argo CD or
  Flux tracking, or when NetBird's expiry doesn't parse; the new value is
  read back before the old token is deleted (reverted: the new token is
  dropped). `renewBefore` ≤ `8736h` (CRD CEL rule and reconcile).
  `weebo_netbird_token_expiry_timestamp_seconds{kind, netbird_instance}`
  (from the instance stores, `status.token.expiresAt`) feeds the chart's
  `WeeboNetbirdTokenExpiringSoon` (< 14 days for 1h). With rotation
  disabled the gauge shows only a token recorded earlier.
- A route's or a network router's single `peer` is resolved by name but
  pinned to the id it first resolved to (`status.peers`): a new device
  taking the name of a removed peer fails `PeerChanged` until the CR
  carries `allow-disruptive-update`.
- D5 and lost answers: a create that fails `NetbirdUnavailable` (NetBird
  may have committed it) looks for an object of that exact name no CR
  records; found, the CR fails `CreateUnconfirmed` naming its id (never
  adopted: import or delete it). Network resources and routers, and setup
  keys (their own create path), are not covered.
- Per-target `key` on setup-key targets: a wrapper around the kit's
  `SecretTarget` (it has no key field).
- `sourcePostureChecks`: `[{external: <NetBird name>}]` until
  `NetbirdPostureCheck` (v0.2) adds `{name}`; resolved through
  `GET /api/posture-checks` (`PostureCheckNotFound`). Owned only when the
  field is present (even `[]`). No D7 dimension: a posture check only
  narrows which source peers a rule admits, it never puts anything into a
  group.
- Policy names: NetBird doesn't keep them unique. The reconcile lists
  NetBird's policies after its sync (`RemoteGateway::named`) and raises
  `PolicyNameShared` (advisory) for another of the same name; the webhook
  refuses a second `NetbirdPolicy` of that name on the same server
  (`ClusterReader::policies_named`, instances resolved, servers compared
  by `server_key`). Two CRs created at once both pass the webhook (the
  advisory catches it).
- `bidirectional` of a policy rule is required (v0.1.3, breaking): the
  dashboard defaults to `true`, the CRD defaulted to `false`.
- Q1: `server.auth.owner` can't replace `/api/setup`. Q2: `429` without
  `Retry-After`; IdP secret never read back.

## Open points

- Requests to the apiserver at rest: the perf harness measures 57.8
  req/min with nothing to reconcile (budget 60, mostly Lease renewals),
  and about 220 req/min with 300 objects in place (each periodic
  reconcile re-reads its CR and patches its status). Not measured by a
  phase yet; worth a look before large accounts.

- Importer limits: Vault targets on the instance's own mount only (no
  additional mounts, none configured in v0.1); one Vault login per setup
  key (`shortcut:`); the IdP always reports `clientSecret` drift (sent once
  on the first reconcile); routers that no peer/peer groups pair
  unambiguously are paired by order. A GitOps tool that
  re-applies the annotation pauses the CR again (documented: drop it from
  the manifests).
- Shortcuts (marked `shortcut:` in code): the cluster reader reads the API
  on every call (no reflector cache) and ignores stores' `labelSelector`;
  two `NetbirdAccountSettings` created at once both apply until the
  webhook's one-per-instance check is the only guard.
- Two instances (`NetbirdInstance`/`NetbirdLocalInstance`) on one NetBird
  server (same URL once normalised: scheme/host case, default port,
  trailing `/`) are one account: claims (`claimants`, the importer's
  guard) and the one-`NetbirdAccountSettings` rule compare servers, not
  instances. A second instance on a server is allowed (a namespace's own
  local instance next to the cluster one is the expected setup). The
  webhook's account-settings check still compares `instanceRef` only, and
  a `NetbirdGroup` reference across two instances of one server is still
  refused (`ReferenceNotReady`).
- Full-replace `PUT`s (a group rename, account settings, DNS settings)
  have no ETag in NetBird: the gateway reads the object in the same call,
  right before its `PUT`, and sends back the peers/resources it read; a
  `429` retry reads again. A peer joining the group (or a setting changed
  elsewhere) between that read and the `PUT`, one round trip, is still
  lost, and nothing restores it: the operator doesn't own membership.
- Many CRD fields lack descriptions (crdgen
  warns); no docs-pages workflow.
- weebo5 import table not drawn (weebo5 out of bounds for this run).

## Next steps

- **v0.2.0**: PostureCheck, DnsZone, User, ServiceUser, AccessToken,
  PeerSettings, audit trigger (the importer is done).
- **v0.3.0**: `NetbirdRoutingPeer`.
- **v0.4.0**: managed mode (render, keys, `/api/setup` bootstrap, adoption,
  upgrade).
