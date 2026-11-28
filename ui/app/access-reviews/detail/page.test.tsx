import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  deleteAccessReview,
  getAccessReview,
  getSession,
  recordAccessReviewDecision,
  updateAccessReview,
} from '@/lib/api';
import type { AccessReviewEntry } from '@/types';
import AccessReviewDetailPage from './page';

const push = jest.fn();
let mockSearch = 'id=q4-admin-access';

jest.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: jest.fn() }),
  useSearchParams: () => new URLSearchParams(mockSearch),
}));

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  deleteAccessReview: jest.fn(),
  getAccessReview: jest.fn(),
  getSession: jest.fn(),
  recordAccessReviewDecision: jest.fn(),
  updateAccessReview: jest.fn(),
}));

const ARN_1 = 'arn:aws:iam::111122223333:role/Admin';
const ARN_2 = 'arn:aws:iam::111122223333:user/deploy';

function base(overrides: Partial<AccessReviewEntry> = {}): AccessReviewEntry {
  return {
    id: 'q4-admin-access',
    name: 'Q4 admin access',
    description: '',
    status: 'active',
    dueAt: null,
    principals: [ARN_1, ARN_2],
    decisions: [],
    snapshot: null,
    summary: null,
    createdAt: '2026-11-01T00:00:00.000Z',
    createdBy: 'analyst@example.com',
    updatedAt: '2026-11-27T00:00:00.000Z',
    updatedBy: 'analyst@example.com',
    decided: 0,
    pending: 2,
    ...overrides,
  };
}

describe('AccessReviewDetailPage', () => {
  beforeEach(() => {
    mockSearch = 'id=q4-admin-access';
    push.mockReset();
    (getAccessReview as jest.Mock).mockReset().mockResolvedValue(base());
    (getSession as jest.Mock).mockResolvedValue({
      email: 'analyst@example.com',
      role: 'Analyst',
      canManageIssues: true,
    });
    (recordAccessReviewDecision as jest.Mock).mockReset();
    (updateAccessReview as jest.Mock).mockReset();
    (deleteAccessReview as jest.Mock).mockReset();
  });

  it('records a decision for one row and sends the principal with it', async () => {
    (recordAccessReviewDecision as jest.Mock).mockResolvedValue(base());
    render(<AccessReviewDetailPage />);

    expect(await screen.findByText(/0 of 2 decided/)).toBeInTheDocument();
    const revokeButtons = screen.getAllByRole('button', { name: 'Revoke' });
    await userEvent.click(revokeButtons[1]);

    await waitFor(() =>
      expect(recordAccessReviewDecision).toHaveBeenCalledWith('q4-admin-access', {
        principalArn: ARN_2,
        decision: 'revoke',
      })
    );
  });

  it('starts a draft review with the record fields', async () => {
    (getAccessReview as jest.Mock).mockResolvedValue(base({ status: 'draft' }));
    (updateAccessReview as jest.Mock).mockResolvedValue(base({ status: 'active' }));
    render(<AccessReviewDetailPage />);

    await userEvent.click(await screen.findByRole('button', { name: /Start review/ }));
    await waitFor(() =>
      expect(updateAccessReview).toHaveBeenCalledWith('q4-admin-access', {
        name: 'Q4 admin access',
        description: '',
        dueAt: null,
        principals: [ARN_1, ARN_2],
        status: 'active',
      })
    );
  });

  it('completes an active review with the record fields', async () => {
    (updateAccessReview as jest.Mock).mockResolvedValue(base({ status: 'completed' }));
    render(<AccessReviewDetailPage />);

    await userEvent.click(await screen.findByRole('button', { name: /Complete review/ }));
    await waitFor(() =>
      expect(updateAccessReview).toHaveBeenCalledWith(
        'q4-admin-access',
        expect.objectContaining({ status: 'completed', principals: [ARN_1, ARN_2] })
      )
    );
  });

  it('renders the completion snapshot with per-principal facts', async () => {
    (getAccessReview as jest.Mock).mockResolvedValue(
      base({
        status: 'completed',
        decided: 2,
        pending: 0,
        decisions: [
          {
            principalArn: ARN_1,
            decision: 'approve',
            note: 'still needed',
            decidedBy: 'analyst@example.com',
            decidedAt: '2026-11-27T00:00:00.000Z',
          },
          {
            principalArn: ARN_2,
            decision: 'revoke',
            note: '',
            decidedBy: 'analyst@example.com',
            decidedAt: '2026-11-27T00:00:00.000Z',
          },
        ],
        summary: {
          generatedAt: '2026-11-28T00:00:00.000Z',
          generatedBy: 'analyst@example.com',
          decisions: { approve: 1, revoke: 1, abstain: 0, pending: 0 },
          snapshotted: 2,
        },
        snapshot: [
          { principalArn: ARN_1, exists: true, label: 'IamRole', isAdmin: true },
          { principalArn: ARN_2, exists: false, label: '', isAdmin: null },
        ],
      })
    );
    render(<AccessReviewDetailPage />);

    expect(await screen.findByRole('heading', { name: 'Completion snapshot' })).toBeInTheDocument();
    expect(screen.getByText('still needed')).toBeInTheDocument();
    expect(screen.getByText('IamRole')).toBeInTheDocument();
    expect(screen.getByText('unknown')).toBeInTheDocument();
    // Completed reviews offer no decision buttons.
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('saves scope edits with parsed principal lines', async () => {
    (updateAccessReview as jest.Mock).mockResolvedValue(base());
    render(<AccessReviewDetailPage />);

    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    const principals = screen.getByLabelText(/Covered principals/);
    await userEvent.clear(principals);
    await userEvent.type(principals, ARN_1);
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }));

    await waitFor(() =>
      expect(updateAccessReview).toHaveBeenCalledWith(
        'q4-admin-access',
        expect.objectContaining({ principals: [ARN_1], status: 'active' })
      )
    );
  });

  it('deletes through a two-step confirmation and returns to the list', async () => {
    (deleteAccessReview as jest.Mock).mockResolvedValue({ id: 'q4-admin-access', deleted: true });
    render(<AccessReviewDetailPage />);

    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    expect(deleteAccessReview).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: /Really delete/ }));

    await waitFor(() => expect(deleteAccessReview).toHaveBeenCalledWith('q4-admin-access'));
    expect(push).toHaveBeenCalledWith('/access-reviews');
  });

  it('hides write controls from a Viewer', async () => {
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    render(<AccessReviewDetailPage />);

    await screen.findByText(/0 of 2 decided/);
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  });
});
