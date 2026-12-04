import { render, screen, within } from '@testing-library/react';
import { getReadableSecrets } from '@/lib/api';
import { ReadableSecretsCard } from './readable-secrets-card';

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  getReadableSecrets: jest.fn(),
}));

const mocked = getReadableSecrets as jest.MockedFunction<typeof getReadableSecrets>;
const USER = 'arn:aws:iam::111122223333:user/alice';
const GROUP = 'arn:aws:iam::111122223333:group/devs';
const SECRET = 'arn:aws:secretsmanager:us-west-2:111122223333:secret:prod/key-Ab12';

describe('ReadableSecretsCard', () => {
  beforeEach(() => mocked.mockReset());

  it('lists each secret with its grant and the group it comes through', async () => {
    mocked.mockResolvedValue({
      through: [{ id: GROUP, name: 'devs', type: 'group' }],
      items: [
        {
          id: SECRET,
          name: 'prod/key',
          accountId: '111122223333',
          region: 'us-west-2',
          mayBeDenied: true,
          grants: [
            {
              policyName: 'ReadProd',
              policyKind: 'managed',
              scope: 'all',
              notAction: false,
              conditional: true,
              via: { id: GROUP, name: 'devs', type: 'group' },
            },
          ],
        },
      ],
      truncated: true,
    });
    render(<ReadableSecretsCard arn={USER} label="IamUser" />);

    const table = await screen.findByRole('table', { name: 'Secrets it can read' });
    expect(mocked).toHaveBeenCalledWith(USER, expect.anything());
    expect(within(table).getByRole('link', { name: 'prod/key' })).toHaveAttribute(
      'href',
      `/secrets/detail?arn=${encodeURIComponent(SECRET)}`
    );
    expect(within(table).getByRole('link', { name: 'devs' })).toHaveAttribute(
      'href',
      `/resources?arn=${encodeURIComponent(GROUP)}`
    );
    expect(within(table).getByText('All resources')).toBeInTheDocument();
    expect(within(table).getByText('Conditional')).toBeInTheDocument();
    expect(within(table).getByText('May be denied')).toBeInTheDocument();
    expect(screen.getByText(/together with its groups' policies/)).toBeInTheDocument();
    expect(screen.getByText(/more may exist/)).toBeInTheDocument();
  });

  it('says when a workload has no role in the graph', async () => {
    mocked.mockResolvedValue({ through: [], items: [], truncated: false });
    render(
      <ReadableSecretsCard
        arn="arn:aws:ec2:us-west-2:111122223333:instance/i-0abc"
        label="Ec2Instance"
      />
    );
    expect(await screen.findByText(/No IAM role for it is in the graph/)).toBeInTheDocument();
    expect(screen.getByText(/Pods on an EKS node/)).toBeInTheDocument();
  });

  it('says when nothing is readable', async () => {
    mocked.mockResolvedValue({ through: [], items: [], truncated: false });
    render(<ReadableSecretsCard arn={USER} label="IamUser" />);
    expect(await screen.findByText(/No identity policy allows it/)).toBeInTheDocument();
  });
});
