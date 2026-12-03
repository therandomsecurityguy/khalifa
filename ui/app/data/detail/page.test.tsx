import { render, screen, within } from '@testing-library/react';
import { ApiError, getAccounts, getDataAsset } from '@/lib/api';
import type { DataAssetDetail } from '@/types';
import DataAssetPage from './page';

let search = '';
jest.mock('next/navigation', () => ({ useSearchParams: () => new URLSearchParams(search) }));
jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  getAccounts: jest.fn(),
  getDataAsset: jest.fn(),
}));

const ARN = 'arn:aws:s3:::payroll-exports';
const mocked = getDataAsset as jest.MockedFunction<typeof getDataAsset>;

function detail(overrides: Partial<DataAssetDetail> = {}): DataAssetDetail {
  return {
    asset: {
      id: ARN,
      type: 'S3Bucket',
      name: '<img src=x onerror=alert(1)>',
      accountId: '111122223333',
      env: 'prod',
      isPublic: true,
      encrypted: true,
      tagClassification: null,
      scannedBy: 'regex',
      finding: {
        dataTypes: ['ssn', 'wandb_api_key'],
        secretCount: 1,
        sampleSize: 40,
        skippedKms: 2,
        confidence: 0.9,
        classification: 'secret',
        engine: 'regex',
        scannedAt: '2026-11-09T04:00:00.000Z',
      },
    },
    dataTypes: [
      { type: 'ssn', category: 'pii', sensitivity: 'high', frameworks: ['GDPR', 'CCPA'] },
      { type: 'wandb_api_key', category: 'secrets', sensitivity: 'high', frameworks: [] },
    ],
    stale: false,
    tagGap: 'untagged',
    issues: [
      {
        id: 'issue/1',
        ruleId: 'RULE-011',
        title: 'Public S3 Bucket with PII',
        severity: 'critical',
        riskScore: 92,
        assetName: 'payroll-exports',
        assetType: 'S3Bucket',
      },
    ],
    issuesUnavailable: false,
    readers: {
      items: [
        {
          id: 'arn:aws:iam::111122223333:role/etl',
          name: 'etl',
          type: 'role',
          admin: false,
          mayBeDenied: false,
          grants: [
            {
              policyName: 'read-exports',
              policyKind: 'inline',
              scope: 'secret',
              notAction: false,
              conditional: false,
            },
          ],
        },
      ],
      truncated: false,
      unavailable: false,
    },
    locations: null,
    ...overrides,
  };
}

describe('DataAssetPage', () => {
  beforeEach(() => {
    mocked.mockReset();
    (getAccounts as jest.Mock).mockResolvedValue({ accounts: [] });
    search = `arn=${encodeURIComponent(ARN)}`;
  });

  it('shows what was found, its regulations, readers, issues and next steps', async () => {
    mocked.mockResolvedValue(detail());
    const { container } = render(<DataAssetPage />);

    const found = await screen.findByRole('table', { name: 'What was found' });
    expect(within(found).getByText('US Social Security number')).toBeInTheDocument();
    expect(within(found).getByText('GDPR, CCPA')).toBeInTheDocument();
    expect(within(found).getByText('Weights & Biases API key')).toBeInTheDocument();

    const readers = screen.getByRole('table', { name: 'Who can read it' });
    expect(within(readers).getByText('This bucket')).toBeInTheDocument();
    expect(within(readers).getByRole('link', { name: 'etl' })).toBeInTheDocument();

    expect(screen.getByRole('link', { name: 'Public S3 Bucket with PII' })).toHaveAttribute(
      'href',
      '/issues/issue%2F1'
    );
    expect(screen.getByText(/Remove the credentials from the objects/)).toBeInTheDocument();
    expect(screen.getByText('Not tagged')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Resource and its connections →' })).toHaveAttribute(
      'href',
      `/resources?arn=${encodeURIComponent(ARN)}`
    );

    // Names from the graph render as text, never markup.
    expect(screen.getByRole('heading', { name: /onerror=alert/ })).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
  });

  it('shows where the data was found, linking only validated objects', async () => {
    mocked.mockResolvedValue(
      detail({
        locations: JSON.stringify([
          { ref: 'exports/2026 q3.csv', piiTypes: ['ssn'], count: 4 },
          { ref: 'evil\u202ekey', piiTypes: ['ssn'], count: 1 },
          { ref: '<img src=x onerror=alert(2)>', piiTypes: ['wandb_api_key'], count: 2 },
        ]),
      })
    );
    const { container } = render(<DataAssetPage />);

    await screen.findByRole('heading', { name: 'Where to look' });
    expect(screen.getByText('exports/2026 q3.csv')).toBeInTheDocument();
    expect(screen.queryByText(/evil/)).toBeNull();
    expect(screen.getByText('<img src=x onerror=alert(2)>')).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    const links = screen.getAllByRole('link', { name: 'Open in S3 console ↗' });
    expect(links[0]).toHaveAttribute(
      'href',
      'https://s3.console.aws.amazon.com/s3/object/payroll-exports?prefix=exports%2F2026%20q3.csv'
    );
    expect(links[0]).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('leaves Where to look out when nothing was located', async () => {
    mocked.mockResolvedValue(detail({ locations: '{not json' }));
    render(<DataAssetPage />);
    await screen.findByRole('table', { name: 'What was found' });
    expect(screen.queryByRole('heading', { name: 'Where to look' })).toBeNull();
  });

  it('rejects a link that does not name a bucket or function without calling the API', async () => {
    search = 'arn=javascript:alert(1)';
    render(<DataAssetPage />);
    expect(await screen.findByText(/does not name an S3 bucket or Lambda function/)).toBeTruthy();
    expect(mocked).not.toHaveBeenCalled();
  });

  it('says so when the asset has no sensitive data', async () => {
    mocked.mockRejectedValue(new ApiError(404, 'Data asset not found'));
    render(<DataAssetPage />);
    expect(await screen.findByText(/No sensitive data was found or tagged/)).toBeInTheDocument();
  });
});
