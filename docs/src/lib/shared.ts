import { defineSite } from '@weebo/operator-docs/site';

// What makes this site weebo-netbird's; everything else comes from
// @weebo/operator-docs.
export const site = defineSite({
  name: 'weebo-netbird',
  description: 'Manage NetBird groups, setup keys, policies, routes, DNS and networks as Kubernetes resources.',
  git: {
    user: 'batleforc',
    repo: 'weebo-netbird',
    branch: 'main',
    contentDir: 'docs/content/docs',
  },
});
