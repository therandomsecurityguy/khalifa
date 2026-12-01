import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createResponseProposal, getResponseProposals, getSession } from '@/lib/api';
import type { ResponseProposal } from '@/types';
import ResponseProposalsPage from './page';

const push = jest.fn();

jest.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: jest.fn() }),
}));

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  createResponseProposal: jest.fn(),
  getResponseProposals: jest.fn(),
  getSession: jest.fn(),
}));

function proposal(overrides: Partial<ResponseProposal> = {}): ResponseProposal {
  return {
    id: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B',
    action: 'deactivate-iam-access-key',
    target: {
      accountId: '111122223333',
      resourceArn: 'arn:aws:iam::111122223333:access-key/AKIAEXAMPLE',
      params: {},
    },
    ruleId: null,
    issueId: null,
    reason: 'Exposed key in a public repository',
    status: 'proposed',
    requestedBy: 'analyst@example.com',
    requestedAt: '2026-11-29T10:00:00.000Z',
    expiresAt: '2026-12-02T10:00:00.000Z',
    decidedBy: null,
    decidedAt: null,
    decisionNote: null,
    statusHistory: [
      { status: 'proposed', at: '2026-11-29T10:00:00.000Z', by: 'analyst@example.com', note: '' },
    ],
    verifiedAt: null,
    verification: null,
    executedAt: null,
    result: null,
    rollbackNote: null,
    ...overrides,
  };
}

describe('ResponseProposalsPage', () => {
  beforeEach(() => {
    push.mockReset();
    (getSession as jest.Mock).mockResolvedValue({
      email: 'analyst@example.com',
      role: 'Analyst',
      canManageIssues: true,
    });
    (getResponseProposals as jest.Mock).mockResolvedValue({
      items: [proposal()],
      truncated: false,
    });
    (createResponseProposal as jest.Mock).mockReset();
  });

  it('lists proposals with status and target, and offers the form to an Analyst', async () => {
    render(<ResponseProposalsPage />);

    expect(
      await screen.findByRole('link', { name: 'Deactivate IAM access key' })
    ).toBeInTheDocument();
    expect(screen.getByText('proposed')).toBeInTheDocument();
    expect(
      screen.getByText('arn:aws:iam::111122223333:access-key/AKIAEXAMPLE')
    ).toBeInTheDocument();
    expect(await screen.findByText('Propose a remediation')).toBeInTheDocument();
    // The no-executor statement is part of the surface, not just the docs.
    expect(screen.getAllByText(/No executor exists/).length).toBeGreaterThan(0);
  });

  it('hides the create form from a Viewer', async () => {
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    render(<ResponseProposalsPage />);

    expect(
      await screen.findByRole('link', { name: 'Deactivate IAM access key' })
    ).toBeInTheDocument();
    expect(screen.queryByText('Propose a remediation')).not.toBeInTheDocument();
  });

  it('records a proposal from the form and opens its detail', async () => {
    (createResponseProposal as jest.Mock).mockResolvedValue(proposal());
    render(<ResponseProposalsPage />);
    await screen.findByText('Propose a remediation');

    await userEvent.type(screen.getByLabelText('Target account id'), '111122223333');
    await userEvent.type(
      screen.getByLabelText('Target resource ARN'),
      'arn:aws:iam::111122223333:access-key/AKIAEXAMPLE'
    );
    await userEvent.type(screen.getByLabelText('Reason'), 'Exposed key in a public repository');
    await userEvent.click(screen.getByRole('button', { name: 'Record proposal' }));

    expect(createResponseProposal).toHaveBeenCalledWith({
      action: 'notify-owners',
      target: {
        accountId: '111122223333',
        resourceArn: 'arn:aws:iam::111122223333:access-key/AKIAEXAMPLE',
      },
      reason: 'Exposed key in a public repository',
    });
    expect(push).toHaveBeenCalledWith('/response-proposals/detail?id=01JCXW0S5V7M8Q9R0T1Y2Z3A4B');
  });

  it('notes when the list is truncated', async () => {
    (getResponseProposals as jest.Mock).mockResolvedValue({ items: [proposal()], truncated: true });
    render(<ResponseProposalsPage />);

    expect(await screen.findByText(/more proposals exist than shown/)).toBeInTheDocument();
  });
});
