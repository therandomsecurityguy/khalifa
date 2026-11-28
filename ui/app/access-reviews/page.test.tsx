import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createAccessReview, getAccessReviews, getSession } from '@/lib/api';
import type { AccessReviewEntry } from '@/types';
import AccessReviewsPage from './page';

const push = jest.fn();

jest.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: jest.fn() }),
}));

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  createAccessReview: jest.fn(),
  getAccessReviews: jest.fn(),
  getSession: jest.fn(),
}));

const ARN_1 = 'arn:aws:iam::111122223333:role/Admin';
const ARN_2 = 'arn:aws:iam::111122223333:user/deploy';
const past = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();

const entry: AccessReviewEntry = {
  id: 'q4-admin-access',
  name: 'Q4 admin access',
  description: '',
  status: 'active',
  dueAt: past,
  principals: [ARN_1, ARN_2],
  decisions: [
    {
      principalArn: ARN_1,
      decision: 'approve',
      note: '',
      decidedBy: 'analyst@example.com',
      decidedAt: '2026-11-27T00:00:00.000Z',
    },
  ],
  snapshot: null,
  summary: null,
  createdAt: '2026-11-01T00:00:00.000Z',
  createdBy: 'analyst@example.com',
  updatedAt: '2026-11-27T00:00:00.000Z',
  updatedBy: 'analyst@example.com',
  decided: 1,
  pending: 1,
};

describe('AccessReviewsPage', () => {
  beforeEach(() => {
    push.mockReset();
    (getSession as jest.Mock).mockResolvedValue({
      email: 'analyst@example.com',
      role: 'Analyst',
      canManageIssues: true,
    });
    (getAccessReviews as jest.Mock).mockResolvedValue({ items: [entry], truncated: false });
    (createAccessReview as jest.Mock).mockReset();
  });

  it('renders campaigns with progress and a passed due date', async () => {
    render(<AccessReviewsPage />);

    expect(await screen.findByRole('heading', { name: 'Reviews (1)' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Q4 admin access' })).toHaveAttribute(
      'href',
      '/access-reviews/detail?id=q4-admin-access'
    );
    expect(screen.getByText('1 of 2 decided')).toBeInTheDocument();
    expect(screen.getByText(/passed/)).toBeInTheDocument();
  });

  it('creates with the parsed principal lines and navigates', async () => {
    (createAccessReview as jest.Mock).mockResolvedValue({ ...entry, id: 'new-review' });
    render(<AccessReviewsPage />);

    await userEvent.type(await screen.findByLabelText('Name'), 'New review');
    await userEvent.type(screen.getByLabelText(/Covered principal ARNs/), `${ARN_1}\n${ARN_2}`);
    await userEvent.click(screen.getByRole('button', { name: /Create review/ }));

    await waitFor(() =>
      expect(createAccessReview).toHaveBeenCalledWith({
        name: 'New review',
        status: 'draft',
        principals: [ARN_1, ARN_2],
      })
    );
    await waitFor(() => expect(push).toHaveBeenCalledWith('/access-reviews/detail?id=new-review'));
  });

  it('hides the create form from a Viewer', async () => {
    (getSession as jest.Mock).mockResolvedValue({
      email: 'viewer@example.com',
      role: 'Viewer',
      canManageIssues: false,
    });
    render(<AccessReviewsPage />);

    await screen.findByRole('heading', { name: 'Reviews (1)' });
    expect(screen.queryByRole('button', { name: /Create review/ })).not.toBeInTheDocument();
  });
});
