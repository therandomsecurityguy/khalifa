import { fireEvent, render, screen, within } from '@testing-library/react';
import { getDataSecurity } from '@/lib/api';
import type { DataSecurity } from '@/types';
import DataSecurityPage from './page';

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  getDataSecurity: jest.fn(),
}));

const mocked = getDataSecurity as jest.MockedFunction<typeof getDataSecurity>;

function data(overrides: Partial<DataSecurity> = {}): DataSecurity {
  return {
    assets: [
      {
        id: 'arn:aws:s3:::payroll',
        type: 'S3Bucket',
        name: 'payroll',
        accountId: '111122223333',
        env: 'prod',
        isPublic: true,
        encrypted: true,
        tagClassification: null,
        scannedBy: 'regex',
        finding: {
          dataTypes: ['ssn', 'aws_secret_key'],
          secretCount: 1,
          sampleSize: 40,
          skippedKms: 2,
          confidence: 0.9,
          classification: 'secret',
          engine: 'regex',
          scannedAt: '2026-11-09T04:00:00.000Z',
        },
      },
    ],
    dataTypes: [
      {
        type: 'aws_secret_key',
        category: 'secrets',
        sensitivity: 'high',
        frameworks: [],
        assets: 1,
      },
      {
        type: 'ssn',
        category: 'pii',
        sensitivity: 'high',
        frameworks: ['GDPR', 'CCPA'],
        assets: 1,
      },
    ],
    alerts: {
      bySeverity: { critical: 1, high: 0, medium: 3, low: 0 },
    },
    coverage: {
      total: 5,
      counts: { macie: 2, regex: 1, none: 1, failed: 1 },
      checkedAt: '2026-11-13T04:03:40.000Z',
      macie: {
        scanned: { count: 2, items: [] },
        failed: {
          count: 1,
          items: [
            { id: 'arn:aws:s3:::locked', name: 'locked', accountId: '1', errorType: 'throttled' },
          ],
        },
      },
      regex: {
        scanned: { count: 1, items: [] },
        failed: { count: 0, items: [] },
        functions: {
          count: 1,
          items: [
            {
              id: 'arn:aws:lambda:us-west-2:1:function:api',
              name: 'api',
              accountId: '1',
            },
          ],
        },
      },
      notScanned: {
        count: 1,
        items: [{ id: 'arn:aws:s3:::build-cache', name: 'build-cache', accountId: '1' }],
      },
      truncated: false,
    },
    truncated: false,
    issuesUnavailable: false,
    ...overrides,
  };
}

describe('DataSecurityPage', () => {
  beforeEach(() => mocked.mockReset());

  it('shows alert totals by severity and coverage', async () => {
    mocked.mockResolvedValue(data());
    render(<DataSecurityPage />);

    const alerts = (await screen.findByRole('heading', { name: 'Data security alerts' })).closest(
      'section'
    )!;
    expect(within(alerts).getByText('4')).toBeInTheDocument();
    expect(within(alerts).getByText('open alerts')).toBeInTheDocument();
    expect(within(alerts).getByText('Medium').nextElementSibling).toHaveTextContent('3');
    expect(within(alerts).getByText('Low').nextElementSibling).toHaveTextContent('0');
    expect(screen.queryByText('Top sensitive data types')).toBeNull();

    const coverage = screen.getByRole('heading', { name: 'Scan coverage' }).closest('section')!;
    expect(
      within(coverage).getByText(/40 objects sampled · 2 KMS-encrypted skipped/)
    ).toBeInTheDocument();
    expect(
      within(coverage).getByText('buckets on the latest scan').previousElementSibling
    ).toHaveTextContent('5');
    const macie = within(coverage).getByRole('heading', { name: 'Macie' }).closest('section')!;
    expect(within(macie).getByText('Failed').nextElementSibling).toHaveTextContent('1');
    // Lists open in a dialog; only groups with rows get a Show link.
    expect(within(macie).getAllByRole('button', { name: 'Show →' })).toHaveLength(1);
    fireEvent.click(within(macie).getByRole('button', { name: 'Show →' }));
    const failed = screen.getByRole('dialog', { name: 'Failed in Macie' });
    expect(within(failed).getByRole('link', { name: 'locked' })).toHaveAttribute(
      'href',
      '/resources?arn=arn%3Aaws%3As3%3A%3A%3Alocked'
    );
    expect(within(failed).getByText('Throttled')).toBeInTheDocument();
    fireEvent.click(within(failed).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).toBeNull();

    const regex = within(coverage).getByRole('heading', { name: 'Regex' }).closest('section')!;
    fireEvent.click(within(regex).getByRole('button', { name: 'Show →' }));
    expect(
      within(screen.getByRole('dialog', { name: 'Lambdas scanned by regex' })).getByRole('link', {
        name: 'api',
      })
    ).toBeInTheDocument();
  });

  it('charts services with sensitive data', async () => {
    mocked.mockResolvedValue(data());
    render(<DataSecurityPage />);

    const services = (
      await screen.findByRole('heading', { name: 'Services with sensitive data' })
    ).closest('section')!;
    expect(
      within(services).getByRole('img', { name: '1 services with sensitive data' })
    ).toBeInTheDocument();
    expect(within(services).getByText('S3')).toBeInTheDocument();
  });

  it('lists findings linked to their resource and filters them', async () => {
    mocked.mockResolvedValue(
      data({
        assets: [
          ...data().assets,
          {
            id: 'arn:aws:rds:us-west-2:111122223333:db:orders',
            type: 'RdsInstance',
            name: 'orders',
            accountId: '111122223333',
            env: null,
            isPublic: null,
            encrypted: null,
            tagClassification: 'restricted',
            finding: null,
            scannedBy: null,
          },
        ],
      })
    );
    render(<DataSecurityPage />);

    const table = await screen.findByRole('table', { name: 'Data findings' });
    expect(within(table).getByRole('link', { name: 'payroll' })).toHaveAttribute(
      'href',
      '/data/detail?arn=arn%3Aaws%3As3%3A%3A%3Apayroll'
    );
    expect(within(table).getByText('Tagged only')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'orders' })).toHaveAttribute(
      'href',
      '/resources?arn=arn%3Aaws%3Ards%3Aus-west-2%3A111122223333%3Adb%3Aorders'
    );
    expect(screen.getByText('Showing 2 of 2 services')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Data category'), { target: { value: 'pii' } });
    expect(within(table).queryByText('orders')).toBeNull();
    expect(screen.getByText('Showing 1 of 1 service')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Search'), { target: { value: 'nothing-matches' } });
    expect(screen.getByText('No services match the current filters')).toBeInTheDocument();
  });

  it('renders service names as text, never as markup', async () => {
    mocked.mockResolvedValue(
      data({ assets: [{ ...data().assets[0], name: '<img src=x onerror=alert(1)>' }] })
    );
    const { container } = render(<DataSecurityPage />);
    await screen.findByText(/onerror=alert/);
    expect(container.querySelector('img')).toBeNull();
  });

  it('warns when results are capped or issues are missing', async () => {
    mocked.mockResolvedValue(data({ truncated: true, issuesUnavailable: true }));
    render(<DataSecurityPage />);
    expect(await screen.findByText(/some are not counted/)).toBeInTheDocument();
    expect(screen.getByText(/alert counts may be incomplete/)).toBeInTheDocument();
  });

  it('shows empty states when nothing has been found', async () => {
    mocked.mockResolvedValue(
      data({
        assets: [],
        dataTypes: [],
        alerts: {
          bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
        },
        coverage: { ...data().coverage, checkedAt: null },
      })
    );
    render(<DataSecurityPage />);
    expect(await screen.findAllByText('No services with sensitive data yet')).toHaveLength(2);
    expect(screen.getByText('open alerts').previousElementSibling).toHaveTextContent('0');
    expect(screen.getByText(/Not scanned yet ·/)).toBeInTheDocument();
  });

  it('shows an error when the request fails', async () => {
    mocked.mockRejectedValue(new Error('boom'));
    render(<DataSecurityPage />);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
  });
});
