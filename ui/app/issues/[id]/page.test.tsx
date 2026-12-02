import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  addIssueComment,
  assignIssue,
  getAccounts,
  getIssue,
  getPathSimulation,
  getRule,
  getSession,
} from '@/lib/api';
import type { IssueDetail } from '@/types';
import IssuePage from './page';

jest.mock('next/navigation', () => ({ useParams: () => ({ id: 'RULE-013-v2-abc' }) }));
jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  addIssueComment: jest.fn(),
  assignIssue: jest.fn(),
  getAccounts: jest.fn(),
  getIssue: jest.fn(),
  getPathSimulation: jest.fn(),
  getRule: jest.fn(),
  getSession: jest.fn(),
}));

const mockedIssue = getIssue as jest.MockedFunction<typeof getIssue>;

const user = 'arn:aws:iam::111122223333:user/ci-deployer';
const key = 'arn:aws:iam::111122223333:user/ci-deployer/access-key/AKIAX3L7Q';

function detail(overrides: Partial<IssueDetail> = {}): IssueDetail {
  return {
    id: 'RULE-013-v2-abc',
    ruleId: 'RULE-013',
    resourcesInvolved: [
      {
        resourceId: user,
        resourceType: 'IamUser',
        resourceName: 'ci-deployer',
        accountId: '111122223333',
      },
      {
        resourceId: key,
        resourceType: 'AccessKey',
        resourceName: 'AKIAX3L7Q',
        accountId: '111122223333',
        region: 'us-east-1',
      },
    ],
    pathSummary: [{ from: user, to: key, edgeType: 'HAS_ACCESS_KEY' }],
    riskScore: 62.4,
    severity: 'high',
    status: 'open',
    createdAt: '2026-10-03T01:30:00.000Z',
    updatedAt: '2026-10-06T04:10:00.000Z',
    owningTeam: 'iam-security',
    remediationHint: 'Rotate the key.',
    metadata: { ruleName: 'Old key', lastRefreshedAt: '2026-10-06T04:10:00.000Z' },
    attackPath: {
      nodes: [
        { id: user, label: 'IamUser', properties: { name: 'ci-deployer', mfa_enabled: false } },
        {
          id: key,
          label: 'AccessKey',
          properties: {
            status: 'Active',
            key_age_days: 131,
            created_date: '2026-05-28T12:00:00.000Z',
          },
        },
      ],
      edges: [{ id: 'e', label: 'HAS_ACCESS_KEY', from: user, to: key }],
    },
    ...overrides,
  };
}

describe('IssuePage involved resources', () => {
  beforeEach(() => {
    (getAccounts as jest.Mock).mockResolvedValue({
      accounts: [{ id: '111122223333', name: 'analytics - test' }],
    });
    (getRule as jest.Mock).mockResolvedValue({
      id: 'RULE-013',
      name: 'IAM User with Active Access Key Older Than 90 Days',
      description: 'Old keys.',
      severityHint: 'high',
      ownerTeam: 'iam-security',
      enabled: true,
    });
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    mockedIssue.mockReset().mockResolvedValue(detail());
  });

  it('shows each resource with the facts that made it match, by account name', async () => {
    render(<IssuePage />);
    const card = (await screen.findByText('Involved resources')).closest('section')!;

    expect(within(card).getByText(/Values are from the latest collection, /)).toBeInTheDocument();
    expect(within(card).getAllByText(/analytics - test/)).toHaveLength(2);
    expect(within(card).getByText('analytics - test · us-east-1')).toBeInTheDocument();
    expect(within(card).getByText('Age')).toBeInTheDocument();
    const age = within(card).getByText('131 days');
    expect(age.className).toContain('text-red-800');
    expect(within(card).queryByText(/^rule:/)).not.toBeInTheDocument();
    expect(within(card).getByText('May 28, 2026')).toBeInTheDocument();
    expect(within(card).getByText('MFA')).toBeInTheDocument();
    expect(within(card).getByText('no').className).not.toContain('text-red-800');
  });

  it('says when a matched resource is no longer in the graph', async () => {
    const base = detail();
    mockedIssue.mockResolvedValue(
      detail({
        attackPath: {
          ...base.attackPath,
          nodes: [
            base.attackPath.nodes[0],
            { id: key, label: 'Missing', properties: { name: 'AKIAX3L7Q', missing: true } },
          ],
        },
      })
    );
    render(<IssuePage />);
    const card = (await screen.findByText('Involved resources')).closest('section')!;

    expect(within(card).getByText(/No longer in the graph/)).toBeInTheDocument();
    expect(within(card).queryByText('Age')).not.toBeInTheDocument();
  });

  it('shows the facts for involved resources off the drawn path', async () => {
    const other = 'arn:aws:iam::111122223333:user/ci-deployer/access-key/AKIAOTHER';
    const base = detail();
    mockedIssue.mockResolvedValue(
      detail({
        resourcesInvolved: [
          ...base.resourcesInvolved,
          { resourceId: other, resourceType: 'AccessKey', resourceName: 'AKIAOTHER' },
        ],
        involvedResources: [
          {
            id: other,
            label: 'AccessKey',
            properties: { status: 'Active', key_age_days: 412 },
          },
        ],
      })
    );
    render(<IssuePage />);
    const card = (await screen.findByText('Involved resources')).closest('section')!;

    expect(within(card).getByText('412 days')).toBeInTheDocument();
    expect(within(card).getByText('131 days')).toBeInTheDocument();
  });

  it('lists several findings on one resource under it, grouped by package', async () => {
    const instance = 'arn:aws:ec2:us-west-2:111122223333:instance/i-1';
    const inspector = 'arn:aws:securityhub:us-west-2::product/aws/inspector';
    const findingIds = ['f1', 'f2', 'f3'].map(
      (id) => `arn:aws:securityhub:us-west-2:111122223333:finding/${id}`
    );
    const titles = [
      'CVE-2026-1 - linux-image-aws',
      'CVE-2026-2 - linux-image-aws',
      'CVE-2026-3 - openssl',
    ];
    mockedIssue.mockResolvedValue(
      detail({
        ruleId: 'RULE-018',
        resourcesInvolved: [
          { resourceId: instance, resourceType: 'Ec2Instance', accountId: '111122223333' },
          ...findingIds.map((resourceId) => ({ resourceId, resourceType: 'SecurityHubFinding' })),
        ],
        pathSummary: [{ from: findingIds[0], to: instance, edgeType: 'DETECTS_ON' }],
        attackPath: {
          nodes: [
            {
              id: findingIds[0],
              label: 'SecurityHubFinding',
              properties: { title: titles[0], severity: 'CRITICAL', product_arn: inspector },
            },
            { id: instance, label: 'Ec2Instance', properties: { state: 'running' } },
          ],
          edges: [],
        },
        involvedResources: findingIds.slice(1).map((id, i) => ({
          id,
          label: 'SecurityHubFinding',
          properties: { title: titles[i + 1], severity: 'HIGH', product_arn: inspector },
        })),
      })
    );
    render(<IssuePage />);
    const card = (await screen.findByText('Involved resources')).closest('section')!;

    expect(within(card).getByText('3 Security Hub findings on this resource')).toBeInTheDocument();
    expect(within(card).getByText('linux-image-aws')).toBeInTheDocument();
    expect(within(card).getByText('openssl')).toBeInTheDocument();
    expect(within(card).getByText('CVE-2026-1')).toBeInTheDocument();
    expect(within(card).queryByText(findingIds[1])).not.toBeInTheDocument();
    expect(within(card).getAllByRole('listitem')[0]).toHaveTextContent('openssl');
  });
});

describe('IssuePage fix simulation', () => {
  beforeEach(() => {
    (getAccounts as jest.Mock).mockResolvedValue({ accounts: [] });
    (getRule as jest.Mock).mockResolvedValue({
      id: 'RULE-013',
      name: 'IAM User with Active Access Key Older Than 90 Days',
      description: 'Old keys.',
      severityHint: 'high',
      ownerTeam: 'iam-security',
    });
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'viewer',
    });
    mockedIssue.mockReset().mockResolvedValue(detail());
    (getPathSimulation as jest.Mock).mockReset();
  });

  it('ranks the fixes by how many matched paths each one clears', async () => {
    (getPathSimulation as jest.Mock).mockResolvedValue({
      ruleId: 'RULE-013',
      ruleName: 'IAM User with Active Access Key Older Than 90 Days',
      totalPaths: 3,
      truncated: false,
      coverage: {
        level: 'aging',
        note: 'Newest complete collection 30h ago; treat the counts as aging evidence.',
      },
      edges: [
        {
          id: 'e1',
          label: 'HAS_ACCESS_KEY',
          from: user,
          to: key,
          pathsUsing: 3,
          remainingPaths: 0,
          worstLikelihood: 0.42,
        },
        {
          id: 'e2',
          label: 'ATTACHED_TO',
          from: user,
          to: 'arn:aws:iam::111122223333:policy/reader',
          pathsUsing: 1,
          remainingPaths: 2,
          worstLikelihood: 0.2,
        },
      ],
    });

    render(<IssuePage />);
    const card = (await screen.findByText('What removes these paths')).closest('section')!;
    await userEvent.click(within(card).getByRole('button', { name: 'Simulate fixes' }));

    expect(getPathSimulation).toHaveBeenCalledWith('RULE-013');
    expect(
      await within(card).findByText(/clears 3 of 3 matched paths · worst likelihood 42%/)
    ).toBeInTheDocument();
    expect(
      within(card).getByText(/clears 1 of 3 matched paths · worst likelihood 20%/)
    ).toBeInTheDocument();
    expect(within(card).getAllByRole('listitem')[0]).toHaveTextContent('HAS_ACCESS_KEY');
    expect(within(card).getByText(/treat the counts as aging evidence/)).toBeInTheDocument();
  });

  it('shows the SLO risk window on an open issue', async () => {
    mockedIssue.mockResolvedValue({
      ...detail(),
      slo: { windowDays: 30, ageDays: 24, burn: 0.8, state: 'burning', breachInDays: 6 },
    });

    render(<IssuePage />);

    expect(await screen.findByText('Risk window')).toBeInTheDocument();
    expect(screen.getByText(/24 of 30 days/)).toHaveTextContent('breaches in 6 days');
  });

  it('labels the graph coverage when the issue was scored', async () => {
    mockedIssue.mockResolvedValue({
      ...detail(),
      metadata: { ...detail().metadata, coverageLevel: 'stale' },
    });

    render(<IssuePage />);

    expect(await screen.findByTestId('coverage-level')).toHaveTextContent(
      'Graph coverage when scored: stale — the path likelihood is tempered down.'
    );
  });

  it('says when no single edge clears a matched path', async () => {
    (getPathSimulation as jest.Mock).mockResolvedValue({
      ruleId: 'RULE-013',
      ruleName: 'IAM User with Active Access Key Older Than 90 Days',
      totalPaths: 0,
      truncated: false,
      edges: [],
    });

    render(<IssuePage />);
    const card = (await screen.findByText('What removes these paths')).closest('section')!;
    await userEvent.click(within(card).getByRole('button', { name: 'Simulate fixes' }));

    expect(
      await within(card).findByText('No single edge clears a matched path.')
    ).toBeInTheDocument();
  });

  it('lists the threat-intel matches recorded on the issue', async () => {
    mockedIssue.mockResolvedValue(
      detail({
        metadata: {
          ...detail().metadata,
          threatIntelMatches: [{ type: 'ip', value: '203.0.113.7', source: 's3://lists/ips.txt' }],
        },
      })
    );

    render(<IssuePage />);

    const card = (await screen.findByText('Threat intelligence')).closest('section')!;
    expect(within(card).getByText('203.0.113.7')).toBeInTheDocument();
    expect(within(card).getByText(/ip · s3:\/\/lists\/ips.txt/)).toBeInTheDocument();
  });

  it('shows no threat-intel card without a match', async () => {
    render(<IssuePage />);
    expect(await screen.findByText('Involved resources')).toBeInTheDocument();
    expect(screen.queryByText('Threat intelligence')).not.toBeInTheDocument();
  });

  it('lists the curated ATT&CK techniques for the rule', async () => {
    mockedIssue.mockResolvedValue(
      detail({
        metadata: {
          ...detail().metadata,
          attackTechniques: [
            {
              id: 'T1078.004',
              name: 'Valid Accounts: Cloud Accounts',
              tactic: 'Privilege Escalation',
            },
          ],
        },
      })
    );

    render(<IssuePage />);

    const card = (await screen.findByText('ATT&CK techniques')).closest('section')!;
    expect(
      within(card).getByText(/T1078\.004 · Valid Accounts: Cloud Accounts/)
    ).toBeInTheDocument();
    expect(within(card).getByText('Privilege Escalation')).toBeInTheDocument();
  });
});

describe('IssuePage case management', () => {
  const analyst = {
    email: 'analyst@example.com',
    role: 'Analyst',
    canManageIssues: true,
  };

  beforeEach(() => {
    (getAccounts as jest.Mock).mockResolvedValue({ accounts: [] });
    (getRule as jest.Mock).mockResolvedValue({
      id: 'RULE-013',
      name: 'IAM User with Active Access Key Older Than 30 Days',
      description: 'Old keys.',
      severityHint: 'high',
      ownerTeam: 'iam-security',
      enabled: true,
    });
    (getPathSimulation as jest.Mock).mockReset();
    (getSession as jest.Mock).mockReset().mockResolvedValue(analyst);
    (addIssueComment as jest.Mock).mockReset().mockResolvedValue({
      id: 'comment-1',
      author: 'analyst@example.com',
      at: '2026-12-01T10:00:00.000Z',
      body: 'notes',
    });
    (assignIssue as jest.Mock).mockReset().mockResolvedValue('owner@example.com');
    mockedIssue.mockReset().mockResolvedValue(detail());
  });

  it('shows the unassigned state and posts a comment as an Analyst', async () => {
    render(<IssuePage />);

    const card = (await screen.findByText('Case')).closest('section')!;
    expect(within(card).getByText('Unassigned')).toBeInTheDocument();
    expect(within(card).getByText('Comments (0)')).toBeInTheDocument();

    await userEvent.type(
      within(card).getByLabelText('Add a comment'),
      'Waiting on the team to rotate'
    );
    await userEvent.click(within(card).getByRole('button', { name: 'Post comment' }));

    await waitFor(() =>
      expect(addIssueComment).toHaveBeenCalledWith(
        'RULE-013-v2-abc',
        'Waiting on the team to rotate'
      )
    );
    await waitFor(() => expect(mockedIssue).toHaveBeenCalledTimes(2));
  });

  it('assigns and clears the owner', async () => {
    mockedIssue.mockResolvedValue(
      detail({
        assignee: {
          email: 'owner@example.com',
          assignedBy: 'admin@example.com',
          assignedAt: '2026-11-30T09:00:00.000Z',
        },
      })
    );
    render(<IssuePage />);

    const card = (await screen.findByText('Case')).closest('section')!;
    expect(within(card).getByText('owner@example.com')).toBeInTheDocument();
    expect(within(card).getByText(/Assigned by admin@example.com/)).toBeInTheDocument();

    await userEvent.click(within(card).getByRole('button', { name: 'Clear' }));
    await waitFor(() => expect(assignIssue).toHaveBeenCalledWith('RULE-013-v2-abc', null));
  });

  it('assigns a new owner from the input', async () => {
    render(<IssuePage />);

    const card = (await screen.findByText('Case')).closest('section')!;
    await userEvent.type(within(card).getByLabelText('Assign owner'), 'owner@example.com');
    await userEvent.click(within(card).getByRole('button', { name: 'Assign' }));

    await waitFor(() =>
      expect(assignIssue).toHaveBeenCalledWith('RULE-013-v2-abc', 'owner@example.com')
    );
  });

  it('renders the comment thread with authors and bodies', async () => {
    mockedIssue.mockResolvedValue(
      detail({
        comments: [
          {
            id: 'comment-1',
            author: 'analyst@example.com',
            at: '2026-11-30T09:00:00.000Z',
            body: 'Flagged to the owning team',
          },
        ],
      })
    );
    render(<IssuePage />);

    const card = (await screen.findByText('Case')).closest('section')!;
    expect(within(card).getByText('Comments (1)')).toBeInTheDocument();
    expect(within(card).getByText('Flagged to the owning team')).toBeInTheDocument();
    expect(within(card).getByText(/analyst@example.com/)).toBeInTheDocument();
  });

  it('shows the case state to a Viewer without any controls', async () => {
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    mockedIssue.mockResolvedValue(
      detail({
        assignee: {
          email: 'owner@example.com',
          assignedBy: 'admin@example.com',
          assignedAt: '2026-11-30T09:00:00.000Z',
        },
      })
    );
    render(<IssuePage />);

    const card = (await screen.findByText('Case')).closest('section')!;
    expect(within(card).getByText('owner@example.com')).toBeInTheDocument();
    expect(within(card).queryByLabelText('Add a comment')).not.toBeInTheDocument();
    expect(within(card).queryByRole('button', { name: 'Assign' })).not.toBeInTheDocument();
    expect(within(card).queryByRole('button', { name: 'Clear' })).not.toBeInTheDocument();
  });
});

describe('IssuePage remediation snippets', () => {
  beforeEach(() => {
    (getAccounts as jest.Mock).mockResolvedValue({ accounts: [] });
    (getRule as jest.Mock).mockResolvedValue({
      id: 'RULE-013',
      name: 'IAM User with Active Access Key Older Than 30 Days',
      description: 'Old keys.',
      severityHint: 'high',
      ownerTeam: 'iam-security',
      enabled: true,
    });
    (getPathSimulation as jest.Mock).mockReset();
    (getSession as jest.Mock).mockReset().mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    mockedIssue.mockReset().mockResolvedValue(detail());
  });

  it('renders curated snippets and copies one', async () => {
    const writeText = jest.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    mockedIssue.mockResolvedValue(
      detail({
        remediation: {
          note: 'Advisory only. Review and adapt before running.',
          snippets: [
            {
              id: 'deactivate-stale-key',
              label: 'AWS CLI — deactivate the stale key',
              language: 'bash',
              body: 'aws iam update-access-key --user-name ci-deployer --status Inactive',
            },
            {
              id: 'private-endpoint-terraform',
              label: 'Terraform — cluster VPC config',
              language: 'hcl',
              body: 'resource "aws_eks_cluster" "this" {}',
            },
          ],
        },
      })
    );

    render(<IssuePage />);

    const card = (await screen.findByText('Remediation snippets')).closest('section')!;
    expect(within(card).getByText('AWS CLI — deactivate the stale key')).toBeInTheDocument();
    expect(within(card).getByText(/update-access-key/)).toBeInTheDocument();
    expect(within(card).getByText(/Advisory only/)).toBeInTheDocument();

    await userEvent.click(within(card).getAllByRole('button', { name: 'Copy' })[0]);
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith(
        'aws iam update-access-key --user-name ci-deployer --status Inactive'
      )
    );
    expect(within(card).getByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('renders nothing when the rule has no snippets', async () => {
    render(<IssuePage />);
    await screen.findByText('Involved resources');
    expect(screen.queryByText('Remediation snippets')).not.toBeInTheDocument();
  });
});
