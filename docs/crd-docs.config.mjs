// Input of `weebo-crd-docs` (@weebo/operator-docs), run by `task recu` /
// `npm run gen:crds`: what the CRD reference pages say beyond the CRDs
// themselves. Paths default to the expected tree (../deploy/crd →
// content/docs/crds + public/crd-schemas).
import { defineConfig } from "@weebo/operator-docs/crd-docs";

const group = (name) => ({ name });

export default defineConfig({
  kindPrefix: "Netbird",
  indexIntro: `Each page lists a kind's \`spec\` fields, shows a minimal example, and has a
form that builds a ready-to-apply manifest. These pages are generated from
the CRDs themselves, so they always match the installed version. For the
ideas behind the fields, start with [Concepts](/docs/concepts).`,
  // Sidebar order follows the order you'd create things in.
  order: [
    "NetbirdInstance",
    "NetbirdLocalInstance",
    "NetbirdNamespacePolicy",
    "NetbirdAccountSettings",
    "NetbirdIdentityProvider",
    "NetbirdGroup",
    "NetbirdSetupKey",
    "NetbirdPolicy",
    "NetbirdNetwork",
    "NetbirdRoute",
    "NetbirdNameserverGroup",
  ],
  guides: {
    NetbirdInstance: ["Concepts", "/docs/concepts#instances"],
    NetbirdLocalInstance: ["Concepts", "/docs/concepts#instances"],
    NetbirdNamespacePolicy: ["The allow-list", "/docs/concepts#the-allow-list"],
    NetbirdSetupKey: ["Setup keys", "/docs/concepts#setup-keys"],
  },
  examples: {
    NetbirdInstance: {
      url: "https://netbird.example.com",
      tokenSecretRef: { name: "netbird-operator-token", namespace: "netbird", key: "token" },
    },
    NetbirdLocalInstance: {
      external: { url: "https://netbird.example.com", tokenSecretRef: { name: "netbird-token", key: "token" } },
    },
    NetbirdNamespacePolicy: {
      rules: [{ namespaces: ["rift"], allowedKinds: ["NetbirdSetupKey"], allowedGroups: ["rift-*"] }],
    },
    NetbirdAccountSettings: { dnsDomain: "netbird.example", lazyConnection: true },
    NetbirdIdentityProvider: {
      type: "oidc",
      issuer: "https://sso.example.com",
      clientIdSecretRef: { name: "netbird-idp", namespace: "netbird", key: "clientId" },
      clientSecretRef: { name: "netbird-idp", namespace: "netbird", key: "clientSecret" },
    },
    NetbirdGroup: { displayName: "devs" },
    NetbirdSetupKey: { ephemeral: true, autoGroups: [group("rift-ci")], secretTargets: [{ name: "rift-ci-netbird" }] },
    NetbirdPolicy: {
      rules: [
        { name: "ssh", bidirectional: false, protocol: "Tcp", ports: ["22"], sources: [group("devs")], destinations: [group("servers")] },
      ],
    },
    NetbirdNetwork: {
      resources: [{ name: "nas", address: "192.168.1.10", groups: [group("lan")] }],
      routers: [{ name: "gateways", peerGroups: [group("gateways")] }],
    },
    NetbirdRoute: { network: "0.0.0.0/0", peerGroups: [group("exit-nodes")], groups: [group("devs")] },
    NetbirdNameserverGroup: { nameservers: [{ ip: "10.0.0.53" }], primary: true, groups: [group("devs")] },
  },
  reference: {
    metricsPrefix: "weebo_netbird",
    extraMetrics: [
      {
        name: "weebo_netbird_netbird_requests_total",
        type: "counter",
        labels: "`operation` (the gateway call, e.g. `create`, `update_account`), `result` (`ok`, `not_found`, `conflict`, `refused`, `rejected`, `rate_limited`, `unavailable`, `error`)",
        description: "NetBird API calls, each attempt counted (a `429` is retried after 1, 2 then 4 s, every call to that server paused meanwhile). At most `WEEBO_NETBIRD_MAX_INFLIGHT` (chart `netbirdMaxInflight`, default 8) run at once per NetBird server",
      },
      {
        name: "weebo_netbird_netbird_request_duration_seconds",
        type: "histogram",
        labels: "`operation`",
        description: "NetBird API call duration",
      },
    ],
    remedies: {
      Reconciled: "Nothing",
      InstanceNotFound: "Create the instance, or fix `instanceRef`",
      InstanceAmbiguous: "Set `instanceRef`",
      InstanceNotAllowed: "Use an instance of the CR's namespace, or have that `NetbirdLocalInstance` list it in `sharedWith`",
      InstanceBindingChanged: "Set `instanceRef.kind` to the instance you want",
      InstanceNotReady: "Fix the instance first (its own `Ready` says why); this CR follows on its own",
      TokenSecretMissing: "Fix `tokenSecretRef`, or create the Secret",
      TokenSecretNotAllowed: "Label the Secret `netbird.weebo.io/instance-token: \"true\"`",
      InvalidSpec: "Fix the spec; the message says what's wrong",
      UnsupportedNetbirdVersion: "Run the NetBird version this operator release supports, or upgrade the operator",
      NetbirdUnavailable: "Check NetBird's health and the URL/CA; retried automatically",
      TokenRejected: "The token was revoked or expired: write a new one into the Secret",
      RateLimited: "Retried automatically; raise NetBird's API rate limit if it persists",
      RemoteError: "Read the message: NetBird's own refusal",
      NetbirdObjectAlreadyExists: "Pick another name, or bind the existing object with the importer",
      RemoteObjectClaimed: "Another CR owns that object: delete it, or import another one",
      AccountSettingsConflict: "Keep one `NetbirdAccountSettings` per instance",
      NamespaceNotAllowed: "Adjust the `NetbirdNamespacePolicy`: allow the kind in this namespace",
      GroupNotAllowed: "Adjust the `NetbirdNamespacePolicy`: allow the group, or use an allowed one",
      GroupNotFound: "Create the group, or wait for the first login that propagates it; retried",
      GroupAmbiguous: "Rename the duplicate group in NetBird, or reference a `NetbirdGroup` by `name`",
      GroupInUse: "Remove what still uses the group; the deletion is retried",
      PeerNotFound: "Fix the peer name, or connect the peer; retried",
      PeerAmbiguous: "Rename one of the peers in NetBird",
      PeerChanged: "Check the new peer is the intended one, then annotate `netbird.weebo.io/allow-disruptive-update: \"true\"` (or rename the device)",
      CreateUnconfirmed: "Import the object the message names (`import-pending`) or delete it in NetBird; retried",
      PolicyNameShared: "Rename one of the policies (`displayName`), or import or delete the other one",
      PostureCheckNotFound: "Create the posture check in NetBird, or fix its name in `sourcePostureChecks`; retried",
      ReferenceNotReady: "Fix the referenced CR or Secret first; retried",
      DisruptiveUpdateRefused: "Annotate `netbird.weebo.io/allow-disruptive-update: \"true\"` to accept a new setup key",
      SecretTargetFailed: "Check RBAC or Vault access, and the target's namespace, name or path",
      SetupKeyValueMismatch: "Check the target holds this key; annotate `rotate-secret` to issue a new one",
      SetupKeyUnusable: "Annotate `rotate-secret` to issue a new key (or raise `usageLimit` / `expiresIn`, with `allow-disruptive-update`)",
      TokenExpiringSoon: "Check `tokenRotation`, or renew the token by hand",
      KubernetesApiError: "Transient; retried automatically",
      Created: "Nothing",
      DriftCorrected: "Nothing, unless it names the same field on every reconcile (a comparison bug, report it)",
      SetupKeyRotated: "Nothing: every target holds the new key",
      TokenRotated: "Nothing",
      Deleted: "Nothing",
      Released: "Nothing",
      LeavesWatchScope: "Set the `force-orphan` annotation first, or move the CR to another release's selector",
    },
    // `task perf`'s report (target/perf/weebo-netbird.json), copied here.
    perfReport: "perf/weebo-netbird.json",
    // Refreshed every week by .github/workflows/perf.yml; the report
    // dates itself.
    perfScheduled: true,
  },
});
