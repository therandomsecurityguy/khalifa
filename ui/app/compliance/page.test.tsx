import { render, screen, within } from '@testing-library/react';
import { getFrameworks, getTrustCenterStatus } from '@/lib/api';
import { trustCenterStatus } from '@/components/trust-center.fixture';
import CompliancePage from './page';

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  getFrameworks: jest.fn(),
  getTrustCenterStatus: jest.fn(),
}));

const mocked = getFrameworks as jest.MockedFunction<typeof getFrameworks>;
const mockedTrust = getTrustCenterStatus as jest.MockedFunction<typeof getTrustCenterStatus>;

describe('CompliancePage', () => {
  beforeEach(() => {
    mocked.mockResolvedValue({ frameworks: [] });
    mockedTrust.mockResolvedValue(trustCenterStatus());
  });

  it('summarises the trust center with new failures and exceptions', async () => {
    render(<CompliancePage />);

    const regression = await screen.findByTestId('regression-row');
    expect(within(regression).getByText('EC2.53')).toBeInTheDocument();
    expect(screen.getByText('Now failing after passing: CIS 5.2')).toBeInTheDocument();
    expect(
      within(screen.getByTestId('exception-row')).getByText('expiring soon')
    ).toBeInTheDocument();
    expect(await screen.findByText('No compliance frameworks available')).toBeInTheDocument();
  });

  it('says when nothing is published because the record is stale', async () => {
    mockedTrust.mockResolvedValue(
      trustCenterStatus({ status: 'STALE', regressionCount: 0, regressions: [], newlyFailing: [] })
    );
    render(<CompliancePage />);

    expect(await screen.findByText(/is stale, so nothing is published/)).toBeInTheDocument();
    expect(screen.queryByTestId('regression-row')).not.toBeInTheDocument();
  });
});
