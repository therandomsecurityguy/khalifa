import { render, screen, within } from '@testing-library/react';
import { ApiError, getAccess } from '@/lib/api';
import AccessPage from './page';

jest.mock('@/lib/api', () => ({ ...jest.requireActual('@/lib/api'), getAccess: jest.fn() }));

const mockedAccess = getAccess as jest.MockedFunction<typeof getAccess>;

describe('AccessPage', () => {
  it('lists each group with its role and explains the default', async () => {
    mockedAccess.mockResolvedValue({
      assignments: [
        { group: 'khalifa-admin', role: 'Admin' },
        { group: 'khalifa-analyst', role: 'Analyst' },
        { group: 'khalifa-viewer', role: 'Viewer' },
      ],
      defaultRole: 'Viewer',
      domain: 'example.com',
    });
    render(<AccessPage />);

    const rows = within(await screen.findByRole('table')).getAllByRole('row');
    expect(rows.slice(1).map((row) => row.textContent)).toEqual([
      'khalifa-adminAdmin',
      'khalifa-analystAnalyst',
      'khalifa-viewerViewer',
    ]);
    expect(screen.getByText(/@example\.com email is a Viewer/)).toBeInTheDocument();
  });

  it('says any vouched email when no domain is configured', async () => {
    mockedAccess.mockResolvedValue({
      assignments: [{ group: 'khalifa-admin', role: 'Admin' }],
      defaultRole: 'Viewer',
      domain: '',
    });
    render(<AccessPage />);

    expect(
      await screen.findByText(/Any email the Access policy vouches for is a Viewer/)
    ).toBeInTheDocument();
  });

  it('tells someone who is not an admin that the page is for admins', async () => {
    mockedAccess.mockRejectedValue(new ApiError(403, 'Insufficient role', 'FORBIDDEN'));
    render(<AccessPage />);
    expect(await screen.findByText('This page is for admins.')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('keeps the standard error for any other failure', async () => {
    mockedAccess.mockRejectedValue(new ApiError(500, 'boom'));
    render(<AccessPage />);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('This page is for admins.')).not.toBeInTheDocument();
  });
});
