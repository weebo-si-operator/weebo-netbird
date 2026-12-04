# weebo-netbird

Kubernetes operator managing the inside of a self-hosted NetBird as CRDs, built on
[weebo-operator-kit](https://github.com/weebo-si-operator/weebo-operator-kit).

| Kind                      | Scope      | What it does |
| ------------------------- | ---------- | ------------ |
| `NetbirdInstance`         | Cluster    | A NetBird to drive: URL, operator token (renewed by the operator), secret store |
| `NetbirdLocalInstance`    | Namespaced | A namespace's own NetBird (`spec.external`) |
| `NetbirdNamespacePolicy`  | Cluster    | Which namespaces may create which kinds, entering which groups |
| `NetbirdAccountSettings`  | Cluster    | The account's settings and DNS management groups (one per instance) |
| `NetbirdIdentityProvider` | Cluster    | An identity provider of the account |
| `NetbirdGroup`            | Cluster    | A group |
| `NetbirdSetupKey`         | Namespaced | A setup key, its value written to Secrets/Vault |
| `NetbirdPolicy`           | Namespaced | An access policy, its rules embedded |
| `NetbirdRoute`            | Namespaced | A network or DNS route |
| `NetbirdNameserverGroup`  | Namespaced | A nameserver group |
| `NetbirdNetwork`          | Namespaced | A network with its resources and routers |

Docs site: `docs/` (`task docs`). State of the project: `HANDOFF.md`.
Spike findings on NetBird 0.84.1: `docs/spike.md`.

## Layout

Hexagonal, one crate per layer, same rules as every weebo operator:

| Crate               | Holds                                                                    |
| ------------------- | ------------------------------------------------------------------------ |
| `netbird-client`    | the hand-written NetBird REST client (typed on owned fields, the rest kept) |
| `domain`            | the reason codes, the owned model, drift, validation, allow-list, version and token rules |
| `api`               | the CRD types (`#[derive(CustomResource)]`), the kit's shared field types |
| `application`       | ports (`RemoteGateway`, `ClusterReader`, `SecretValues`…), the `Reconcile` use cases, admission checks |
| `adapters-outbound` | the NetBird gateway, its factory, the cluster reader, the secret stores |
| `adapters-inbound`  | the controllers (one generic for every remote kind) and the admission webhook |
| `operator`          | the binary: telemetry, leader election, webhook server, controllers      |
| `crdgen`            | writes `deploy/crd/` from `api` (CRDs, and `links.json` for the CRD IDE)  |
| `testkit`           | envtest and fakes for the integration tests                               |

`deploy/charts/weebo-netbird` is a thin chart on the kit's library
chart: `templates/_params.tpl` holds what is the operator's own (group,
kinds, env, egress), `values.yaml` follows the kit's values contract.

## Tasks

```bash
task lint        # fmt --check, clippy -D warnings, actionlint, hadolint
task lint:helm   # helm lint + the kit's smoke renders
task test        # unit + contract tests
task test:all    # + contract (wiremock) and envtest integration tests
task test:live-netbird  # the gateway against netbird-server 0.84.1 in podman
task docs        # the docs site (docs/)
task coverage    # cargo llvm-cov, fails under 85%
task audit       # cargo-deny + trivy + trivy config
task kit:sync TAG=vX.Y.Z  # move to another kit release (crates, tasks, CI, chart, cog.toml)
```

`lint`, `audit`, `coverage`, `doctor` and the chart tasks are the kit's
(`tasks/*.yaml`, included remotely and pinned by checksum); CI calls the
kit's reusable `checks.yml`.
