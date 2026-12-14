import { OperatorHome } from '@weebo/operator-docs/site';
import { site } from '@/lib/shared';

export default function HomePage() {
  return (
    <OperatorHome
      site={site}
      label="Kubernetes operator · NetBird 0.84, 0.85"
      caption="Manage the inside of an existing self-hosted NetBird — groups, setup keys, access policies, routes, DNS and networks — as Kubernetes custom resources, with GitOps-friendly status and a namespace allow-list."
      actions={[
        { href: '/docs/getting-started', label: 'Get started', primary: true },
        { href: '/docs', label: 'Read the docs' },
        { href: '/docs/ide', label: 'Access the CRD IDE' },
      ]}
      install={`helm install weebo-netbird \\
  oci://ghcr.io/weebo-si-operator/charts/weebo-netbird \\
  --namespace weebo-netbird --create-namespace`}
      example={{
        title: 'Give a CI runner a setup key',
        yaml: `apiVersion: netbird.weebo.io/v1alpha1
kind: NetbirdSetupKey
metadata:
  name: rift-ci
  namespace: rift
spec:
  ephemeral: true
  autoGroups:
    - name: rift-ci
  secretTargets:
    - name: rift-ci-netbird`,
      }}
      features={[
        {
          title: 'Declare the network',
          body: 'Groups, policies, routes, nameservers and networks are Kubernetes resources. Apply YAML, and the operator keeps NetBird in line with it, writing only what differs.',
          href: '/docs/getting-started',
          link: 'Quickstart',
        },
        {
          title: 'Hand out setup keys',
          body: 'A namespace asks for a setup key; the operator issues it and writes it to a Secret or Vault, re-issues it when a target loses it, and rotates it on request.',
          href: '/docs/concepts#setup-keys',
          link: 'Setup keys',
        },
        {
          title: 'Fence namespaces',
          body: 'An allow-list says which namespaces may create which kinds, putting peers into which groups. It is enforced by an admission webhook, before anything reaches NetBird.',
          href: '/docs/concepts#the-allow-list',
          link: 'The allow-list',
        },
      ]}
    />
  );
}
