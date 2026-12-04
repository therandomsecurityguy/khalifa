import { render, screen, within } from '@testing-library/react';
import { ApiError, getAccess } from '@/lib/api';
import AccessPage from './page';

jest.mock('@/lib/api', () => ({ ...jest.requireActual('@/lib/api'), getAccess: jest.fn() }));

const mockedAccess = getAccess as jest.MockedFunction<typeof getAccess>;

const member = (username: string, email: string) => ({
  username,
  email,
  status: 'CONFIRMED',
  enabled: true,
});

describe('AccessPage', () => {
  it('lists each member with their role and group, and explains the default', async () => {
    mockedAccess.mockResolvedValue({
      assignments: [
        {
          group: 'khalifa-admin',
          role: 'Admin',
          members: [member('admin', 'admin@example.com')],
          membersTruncated: false,
        },
        {
          group: 'khalifa-analyst',
          role: 'Analyst',
          members: [member('analyst-user', 'analyst@example.com')],
          membersTruncated: false,
        },
        { group: 'khalifa-viewer', role: 'Viewer', members: [], membersTruncated: false },
      ],
      defaultRole: 'Viewer',
      domain: 'example.com',
      membersUnavailable: false,
    });
    render(<AccessPage />);

    const rows = within(await screen.findByRole('table')).getAllByRole('row');
    expect(rows.slice(1).map((row) => row.textContent)).toEqual([
      'admin@example.comAdminkhalifa-admin',
      'analyst@example.comAnalystkhalifa-analyst',
    ]);
    expect(screen.getByText(/@example\.com email is a Viewer/)).toBeInTheDocument();
  });

  it('shows the group model and says why members are missing when Cognito is unavailable', async () => {
    mockedAccess.mockResolvedValue({
      assignments: [
        { group: 'khalifa-admin', role: 'Admin', members: [], membersTruncated: false },
        { group: 'khalifa-analyst', role: 'Analyst', members: [], membersTruncated: false },
        { group: 'khalifa-viewer', role: 'Viewer', members: [], membersTruncated: false },
      ],
      defaultRole: 'Viewer',
      domain: 'example.com',
      membersUnavailable: true,
    });
    render(<AccessPage />);

    const table = await screen.findByRole('table', {
      name: 'Cognito groups and the role each grants',
    });
    expect(
      within(table)
        .getAllByRole('row')
        .slice(1)
        .map((row) => row.textContent)
    ).toEqual(['khalifa-adminAdmin', 'khalifa-analystAnalyst', 'khalifa-viewerViewer']);
    expect(screen.getByText(/members are not listed/)).toBeInTheDocument();
  });

  it('says so when the groups are empty', async () => {
    mockedAccess.mockResolvedValue({
      assignments: [
        { group: 'khalifa-admin', role: 'Admin', members: [], membersTruncated: false },
        { group: 'khalifa-analyst', role: 'Analyst', members: [], membersTruncated: false },
        { group: 'khalifa-viewer', role: 'Viewer', members: [], membersTruncated: false },
      ],
      defaultRole: 'Viewer',
      domain: '',
      membersUnavailable: false,
    });
    render(<AccessPage />);

    expect(await screen.findByText('No one holds a role yet.')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(
      screen.getByText(/Any email the Access policy vouches for is a Viewer/)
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
