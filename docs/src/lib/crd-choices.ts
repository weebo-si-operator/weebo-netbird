// Guided choices of the manifest builder (`<CrdForm>`, @weebo/operator-docs):
// some kinds accept mutually exclusive ways of doing one thing. The schema
// can only say "these are all optional"; this table says which go together,
// so the form asks "how?" first and shows only the matching fields.
//
// Field names are `spec` keys. A kind not listed here gets the plain form.
// Keep them in sync with the CRDs when renaming a field.

import type { CrdChoices } from "@weebo/operator-docs/crd-form";

export const CHOICES: CrdChoices = {
  NetbirdRoute: [
    {
      id: "destination",
      label: "Routes",
      options: [
        { id: "network", label: "A network", hint: "A CIDR, `0.0.0.0/0` for an exit node.", fields: ["network"], require: ["network"] },
        { id: "domains", label: "Domains", hint: "DNS routes: the peers resolve and route these domains.", fields: ["domains"], require: ["domains"] },
      ],
    },
    {
      id: "via",
      label: "Through",
      options: [
        { id: "peer", label: "One peer", hint: "A routing peer, by its NetBird name.", fields: ["peer"], require: ["peer"] },
        { id: "groups", label: "Peer groups", hint: "Every peer of these groups (high availability).", fields: ["peerGroups"], require: ["peerGroups"] },
      ],
    },
  ],
  NetbirdSetupKey: [
    {
      id: "target",
      label: "Key written to",
      options: [
        {
          id: "default",
          label: "Default Secret",
          hint: "One Kubernetes Secret named after the CR, key NB_SETUP_KEY (the instance's default backend).",
          fields: [],
        },
        {
          id: "explicit",
          label: "Secret targets",
          hint: "Kubernetes Secrets and/or Vault paths you name, each with its own key.",
          fields: ["secretTargets"],
          require: ["secretTargets"],
        },
      ],
    },
  ],
};
