import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  approveResponseProposal,
  denyResponseProposal,
  getResponseProposal,
  getSession,
} from '@/lib/api';
import type { ResponseProposal } from '@/types';
import ResponseProposalDetailPage from './page';

const PROPOSAL_ID = '01JCXW0S5V7M8Q9R0T1Y2Z3A4B';
const ACCOUNT = '111122223333';
const KEY_ID = 'AKIAEXAMPLE123456789';
let mockSearch = `id=${PROPOSAL_ID}`;

jest.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(mockSearch),
}));

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  approveResponseProposal: jest.fn(),
  denyResponseProposal: jest.fn(),
  getResponseProposal: jest.fn(),
  getSession: jest.fn(),
}));

function proposal(overrides: Partial<ResponseProposal> = {}): ResponseProposal {
  return {
    id: PROPOSAL_ID,
    action: 'deactivate-iam-access-key',
    target: {
      accountId: '111122223333',
      resourceArn: 'arn:aws:iam::111122223333:access-key/AKIAEXAMPLE',
      params: {},
    },
    ruleId: 'RULE-018',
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

describe('ResponseProposalDetailPage', () => {
  beforeEach(() => {
    mockSearch = `id=${PROPOSAL_ID}`;
    (getResponseProposal as jest.Mock).mockReset().mockResolvedValue(proposal());
    (getSession as jest.Mock).mockResolvedValue({
      email: 'admin@example.com',
      role: 'Admin',
      canManageIssues: true,
    });
    (approveResponseProposal as jest.Mock).mockReset();
    (denyResponseProposal as jest.Mock).mockReset();
  });

  it('lets an Admin approve with a note and reloads the proposal', async () => {
    (approveResponseProposal as jest.Mock).mockResolvedValue(
      proposal({ status: 'approved', decidedBy: 'admin@example.com' })
    );
    render(<ResponseProposalDetailPage />);

    await screen.findByText('Exposed key in a public repository');
    await userEvent.type(screen.getByLabelText('Note (optional)'), 'verified with the owner');
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }));

    await waitFor(() =>
      expect(approveResponseProposal).toHaveBeenCalledWith(PROPOSAL_ID, 'verified with the owner')
    );
    await waitFor(() => expect(getResponseProposal).toHaveBeenCalledTimes(2));
    expect(screen.getAllByText(/Nothing executes\./).length).toBeGreaterThan(0);
  });

  it('lets an Admin deny with an empty note', async () => {
    (denyResponseProposal as jest.Mock).mockResolvedValue(
      proposal({ status: 'denied', decidedBy: 'admin@example.com' })
    );
    render(<ResponseProposalDetailPage />);

    await screen.findByText('Exposed key in a public repository');
    await userEvent.click(screen.getByRole('button', { name: 'Deny' }));

    await waitFor(() => expect(denyResponseProposal).toHaveBeenCalledWith(PROPOSAL_ID, ''));
  });

  it('tells an Analyst that Admin approval is required, without decision buttons', async () => {
    (getSession as jest.Mock).mockResolvedValue({
      email: 'analyst@example.com',
      role: 'Analyst',
      canManageIssues: true,
    });
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText(/Admin approval required/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Deny' })).not.toBeInTheDocument();
  });

  it('shows the recorded decision for a decided proposal, without buttons', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(
      proposal({
        status: 'approved',
        decidedBy: 'admin@example.com',
        decidedAt: '2026-11-29T12:00:00.000Z',
        decisionNote: 'verified with the owner',
        statusHistory: [
          {
            status: 'proposed',
            at: '2026-11-29T10:00:00.000Z',
            by: 'analyst@example.com',
            note: '',
          },
          {
            status: 'approved',
            at: '2026-11-29T12:00:00.000Z',
            by: 'admin@example.com',
            note: 'verified with the owner',
          },
        ],
      })
    );
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText(/by admin@example.com/)).toBeInTheDocument();
    expect(screen.getAllByText('verified with the owner').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.getAllByText(/an approved proposal still expires/).length).toBeGreaterThan(0);
  });

  it('states that an expired proposal cannot be decided', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(proposal({ status: 'expired' }));
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText(/cannot be approved or denied/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('shows the not-yet-verified state', async () => {
    render(<ResponseProposalDetailPage />);
    expect(await screen.findByText(/Not verified yet/)).toBeInTheDocument();
  });

  it('renders a recorded ready verification', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(
      proposal({
        verifiedAt: '2026-11-30T10:00:00.000Z',
        verification: {
          outcome: 'ready',
          reasons: [],
          source: 'graph',
          checkedAt: '2026-11-30T10:00:00.000Z',
        },
      })
    );
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText('ready')).toBeInTheDocument();
    expect(screen.getByText(/checked/)).toBeInTheDocument();
    expect(screen.getByText(/A pre-check only/)).toBeInTheDocument();
  });

  it('renders a blocked verification with its reasons', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(
      proposal({
        verifiedAt: '2026-11-30T10:00:00.000Z',
        verification: {
          outcome: 'blocked',
          reasons: ['key status is Inactive, not Active'],
          source: 'graph',
          checkedAt: '2026-11-30T10:00:00.000Z',
        },
      })
    );
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText('blocked')).toBeInTheDocument();
    expect(screen.getByText('key status is Inactive, not Active')).toBeInTheDocument();
  });

  it('shows the executing state while a proposal is claimed', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(proposal({ status: 'executing' }));
    render(<ResponseProposalDetailPage />);

    expect(await screen.findByText(/Executing —/)).toBeInTheDocument();
  });

  it('renders a succeeded execution with post-verification and the rollback note', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(
      proposal({
        status: 'succeeded',
        executedAt: '2026-11-30T10:00:00.000Z',
        result: {
          accountId: ACCOUNT,
          accessKeyId: KEY_ID,
          userName: 'deploy',
          statusBefore: 'Active',
          statusAfter: 'Inactive',
          verified: true,
          lastUsedAt: '2026-11-20T00:00:00.000Z',
          lastUsedService: 's3',
          finishedAt: '2026-11-30T10:00:00.000Z',
        },
        rollbackNote: 'Re-activate with iam:UpdateAccessKey Status=Active.',
      })
    );
    render(<ResponseProposalDetailPage />);

    expect(await screen.findAllByText('succeeded')).not.toHaveLength(0);
    expect(screen.getByText(/post-verified/)).toBeInTheDocument();
    expect(screen.getByText(/Rollback: Re-activate/)).toBeInTheDocument();
    expect(screen.getByText('Inactive')).toBeInTheDocument();
  });

  it('renders a failed execution with its reason', async () => {
    (getResponseProposal as jest.Mock).mockResolvedValue(
      proposal({
        status: 'failed',
        executedAt: '2026-11-30T10:00:00.000Z',
        result: {
          statusAfter: 'Active',
          verified: false,
          reason: 'mutation did not take effect',
          finishedAt: '2026-11-30T10:00:00.000Z',
        },
        rollbackNote: '',
      })
    );
    render(<ResponseProposalDetailPage />);

    expect(await screen.findAllByText('failed')).not.toHaveLength(0);
    expect(screen.getByText('mutation did not take effect')).toBeInTheDocument();
  });
});
