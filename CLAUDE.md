# Weebo NetBird

Kubernetes operator that manages objects inside a NetBird management
server (0.84+) — groups, setup keys, policies, routes, nameserver
groups, networks, account settings, identity providers — as CRDs. Sibling
of weebo-forgejo and weebo-authentik, same architecture and conventions.
**weebo-operator-kit `docs/rfc-0010-netbird.md`** is the authoritative
design doc (decisions `D1`…`D27`); `HANDOFF.md` is the current state and
the deviations from the RFC; `docs/spike.md` what a real 0.84.1 showed.
Read them before any non-trivial change.

## Architecture (hexagonal)

Shared plumbing lives in **weebo-operator-kit** (`../weebo-operator-kit`,
see its `docs/plan.md`): reason-code machinery, allow-list engine, secret
stores (Kubernetes, Vault), telemetry, leader election, webhook TLS
server, conditions/Events, metrics, envtest, the shared `tasks/*.yaml`.
Fix shared behaviour in the kit, release it, then bump the `weebo-kit-*`
tags in `Cargo.toml` and the pinned task URLs/checksums in
`Taskfile.yaml`. Never push a `path = "../weebo-operator-kit/..."`.

- `crates/domain` — pure logic (`ReasonCode` catalog, allow-list
  dimensions `groups` and `peers`, the NetBird model and drift). No
  `kube`/`http` dependency.
- `crates/api` — the CRD types. Their doc comments are the CRD schema
  descriptions. `status.rs` is shared by every CRD.
- `crates/application` — `reconcile_*` use cases and port traits
  (`ports.rs`); `use_cases/admission.rs` holds the checks and the D7
  inputs (`groups_of_*`, `peers_of_*`) shared by the webhook and the
  reconcilers; `use_cases/import.rs` the importer's adoption plan.
  `test_support` (feature `test-support`): `FakeGateway`, `FakeCluster`,
  `World`.
- `crates/adapters-inbound` — kube-runtime controllers, admission webhook.
- `crates/adapters-outbound` — `NetbirdGateway` over `netbird-client`,
  `KubeClusterReader`, secret store factory.
- `crates/netbird-client` — written by hand (D1, no usable OpenAPI): only
  owned fields are typed, the rest is kept and sent back on `PUT` (D9).
- `crates/operator` (binary), `crates/crdgen` (writes `deploy/crd/`),
  `crates/importer` (`weebo-netbird-importer`, the only adoption path),
  `crates/testkit` (envtest harness).
- Generated, committed, never hand-edited: `deploy/crd/`, the chart's
  `templates/crds/`, `docs/content/docs/crds/`, `docs/public/crd-schemas/`,
  `docs/content/docs/reference/` (`task recu` rewrites them all; a status
  or spec change touches every CRD sharing it).

## Rules

- Every reconcile that creates a remote object records its id, even when
  a later step of the same pass fails: a retry must never create it
  again. A remote object nobody records is a leak (a live setup key is a
  credential).
- D7 is enforced twice, by the webhook and by the reconciler, from the
  same `admission.rs` functions: a new field that puts a peer or a
  resource somewhere must feed `groups_of_*` or `peers_of_*`.
- New reason codes go in `crates/domain/src/error.rs` with a doc comment
  (it becomes the reference page).
- The weebo-good-practice lints apply: a panic site outside tests needs
  its own `#[expect(..., reason)]`.

## Common commands

```bash
task lint                # fmt --check, clippy -D warnings, actionlint, chart
task test                # unit + contract (wiremock) tests
task test:all            # + envtest controller tests (task doctor first)
task test:live-netbird   # against a podman netbird-server (bootstrapped by scripts/live-netbird.sh)
task coverage            # every layer, live suites included; fails under 90% lines
task recu                # regenerate CRDs, chart copies, docs reference pages
task audit               # cargo-deny + trivy + npm audit (docs)
task docs                # docs dev server; task docs:build to lint + build
```

<!-- WeeboDevEnv Dedicated instruction --->

# Weebo Dev Env - Guideline for the Weebo Dev Env

## Taskfile

All the commands are controlled through Taskfile and need the `desc` field filled in so anyone can understand what the command does.

If multiple commands share the same target (like launching tests), split them into a separate taskfile placed in the `.tasks` folder. Do not use `.task` (singular): that directory is Task's internal cache for checksums/fingerprints and should stay gitignored.

## Mise

Mise is the de-facto package manager. You never have root rights, so use mise whenever a new tool is needed.

## Git / Commits

Commits follow the Conventional Commits format, enforced by [Cocogitto](https://github.com/cocogitto/cocogitto) (`cog.toml`): the commit-msg hook runs `cog verify`, and the pre-commit hook runs `task recu`, `task lint`, gitleaks and the whitespace/end-of-line scripts. Write commit messages accordingly (e.g. `feat: ...`, `fix: ...`).

You don't have the right to commit directly has all commit should be signed and signed-off by the user, if you want to provide a commit message, do so by creating a file and providing the command to validate if the commit message is okay for the user. if you do so, always add that you are a co-owner.

## Skills

Weebo Dev skills exist and can be found [here](https://github.com/batleforc/weebo-skills). The most important one if you work on UI is the monofolio skill, which is a design system.

## Doc / Gen / Guideline

### Backend

If you create a backend that exposes an api in Rust, use [Utoipa](https://github.com/juhaku/utoipa) with its Scalar crate for the ui, so the swagger doc is written as you write the api.

### Frontend

If you create a frontend that consumes the backend, use the generated swagger spec and generate the client to call it with [HeyApi](https://github.com/hey-api/hey-api) and its axios plugin.

### Global Doc

For every project, maintain a docs folder, either as plain markdown or with a static fumadocs site to generate the doc (ask the user which one they want).

### Version and security

Always create an audit task (invoked with `task audit`). Its goal is to check for any CVE in the dependencies and the Containerfile. Use the tool matching the stack: `cargo audit` (or `cargo deny`) for Rust, `pnpm audit` for JS/TS, and `trivy` (or `grype`) for the Containerfile/image.

Also, as much as possible, use the latest version of a package as long as it doesn't have a CVE.

### Dockerfile / Containerfile

As much as possible, use a multi-staged build in order to reduce the final image size. If you need a Containerfile reference, you can check [this repo](https://github.com/batleforc/batlehub) which has a Containerfile and a Containerfile.hardened.

<!-- /WeeboDevEnv Dedicated instruction --->
