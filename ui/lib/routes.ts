export interface AppRoute {
  href: string;
  label: string;
  // Other top-level paths that belong to this page, such as Identity's tools.
  includes?: readonly string[];
  // Hidden from the nav unless the session role is Admin; the API enforces it.
  adminOnly?: boolean;
}

// The top bar shows the sections; the row beneath lists the current section's pages.
export const APP_SECTIONS: ReadonlyArray<{ label: string; routes: readonly AppRoute[] }> = [
  { label: 'Boards', routes: [{ href: '/trends', label: 'Trends' }] },
  {
    label: 'Risks',
    routes: [
      { href: '/issues', label: 'Issues' },
      { href: '/risks', label: 'Risk register' },
      { href: '/vendors', label: 'Vendor register' },
      { href: '/access-reviews', label: 'Access reviews' },
      { href: '/response-proposals', label: 'Response proposals' },
      { href: '/compliance', label: 'Compliance' },
      { href: '/rules', label: 'Rules' },
    ],
  },
  {
    label: 'Inventory',
    routes: [
      { href: '/resources', label: 'Resources' },
      { href: '/attack-paths', label: 'Attack paths' },
      { href: '/attack-scenarios', label: 'Scenarios' },
      { href: '/identity', label: 'Identity', includes: ['/least-privilege'] },
      { href: '/secrets', label: 'Secrets' },
      { href: '/data', label: 'Data security' },
    ],
  },
  {
    label: 'AI',
    routes: [
      { href: '/ai', label: 'AI inventory' },
      { href: '/ai/shadow', label: 'Shadow AI' },
      { href: '/ai/use-cases', label: 'Use cases' },
    ],
  },
  {
    label: 'Connectors',
    routes: [
      { href: '/data-sources', label: 'Data sources' },
      { href: '/integrations', label: 'Integrations' },
      { href: '/access', label: 'Access', adminOnly: true },
    ],
  },
];

// The nav for a session role: admin-only pages disappear for everyone else,
// though the API is the actual gate.
export function sectionsFor(role: string | undefined): typeof APP_SECTIONS {
  return APP_SECTIONS.map((section) => ({
    ...section,
    routes: section.routes.filter((route) => !route.adminOnly || role === 'Admin'),
  }));
}

export const APP_ROUTES: readonly AppRoute[] = APP_SECTIONS.flatMap((section) => section.routes);

const within = (pathname: string, href: string) =>
  pathname === href || pathname.startsWith(`${href}/`);

export function activeRoute(pathname: string): AppRoute | undefined {
  // The most specific matching route wins, so a parent path (`/ai`) does not
  // swallow its children (`/ai/shadow`).
  return [...APP_ROUTES]
    .filter((route) =>
      [route.href, ...(route.includes ?? [])].some((href) => within(pathname, href))
    )
    .sort((a, b) => b.href.length - a.href.length)[0];
}

export const IDENTITY_ROUTES = [
  {
    href: '/identity/effective-permissions',
    label: 'Effective permissions',
    description: 'Resolved allow, deny, and conditional grants for a principal.',
  },
  {
    href: '/identity/escalation-paths',
    label: 'Escalation paths',
    description: 'Privilege-escalation and lateral-movement paths.',
  },
  {
    href: '/identity/unused-permissions',
    label: 'Unused permissions',
    description: 'Used versus unused actions from CloudTrail usage.',
  },
  {
    href: '/identity/rightsizing',
    label: 'Rightsizing',
    description: 'On-demand least-privilege recommendation for one principal.',
  },
  {
    href: '/identity/trust-graph',
    label: 'Trust graph',
    description: 'IAM TRUSTS edges, bounded and pageable.',
  },
  {
    href: '/least-privilege',
    label: 'Least privilege',
    description: 'Sweep findings across accounts.',
  },
] as const;

export function dataAssetHref(arn: string): string {
  return `/data/detail?arn=${encodeURIComponent(arn)}`;
}

export function secretHref(arn: string): string {
  return `/secrets/detail?arn=${encodeURIComponent(arn)}`;
}

export function resourceHref(arn: string): string {
  return `/resources?arn=${encodeURIComponent(arn)}`;
}

export function aiAgentHref(arn: string): string {
  return `/ai/detail?arn=${encodeURIComponent(arn)}`;
}

export function aiUseCaseHref(id: string): string {
  return `/ai/use-cases/detail?id=${encodeURIComponent(id)}`;
}

export function riskHref(id: string): string {
  return `/risks/detail?id=${encodeURIComponent(id)}`;
}

export function vendorHref(id: string): string {
  return `/vendors/detail?id=${encodeURIComponent(id)}`;
}

export function accessReviewHref(id: string): string {
  return `/access-reviews/detail?id=${encodeURIComponent(id)}`;
}

export function responseProposalHref(id: string): string {
  return `/response-proposals/detail?id=${encodeURIComponent(id)}`;
}

export function principalHref(path: string, principal: string): string {
  return `${path}?principal=${encodeURIComponent(principal)}`;
}
