# Examples

One commented manifest per kind, in the order they build on each other:

| File | Kind | Scope |
| --- | --- | --- |
| `netbirdinstance.yaml` | NetbirdInstance — a NetBird server and the operator's token | cluster |
| `netbirdlocalinstance.yaml` | NetbirdLocalInstance — a server owned by one namespace | namespaced |
| `netbirdnamespacepolicy.yaml` | NetbirdNamespacePolicy — who may declare what, into which groups | cluster |
| `netbirdgroup.yaml` | NetbirdGroup | cluster |
| `netbirdaccountsettings.yaml` | NetbirdAccountSettings | cluster |
| `netbirdidentityprovider.yaml` | NetbirdIdentityProvider | cluster |
| `netbirdsetupkey.yaml` | NetbirdSetupKey — Kubernetes and Vault targets | namespaced |
| `netbirdpolicy.yaml` | NetbirdPolicy | namespaced |
| `netbirdroute.yaml` | NetbirdRoute | namespaced |
| `netbirdnameservergroup.yaml` | NetbirdNameserverGroup | namespaced |
| `netbirdnetwork.yaml` | NetbirdNetwork | namespaced |

The namespaced ones live in `team-a`, allowed by the
`NetbirdNamespacePolicy` example (groups `team-a-*`). Replace the URLs,
Secret names and CIDRs with yours.

`task e2e:examples` checks every file against the CRDs — schema and CEL
rules, through `kubectl apply --dry-run=server` on a throwaway kind
cluster holding the CRDs only (no webhook, so not the allow-list).
`deploy/e2e/` holds the set the kind e2e really applies against NetBird.
