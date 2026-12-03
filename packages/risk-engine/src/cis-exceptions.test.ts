import { ExceptionIndex, parseExceptions, type ComplianceException } from './cis-exceptions';
import { reconcile, reconciliationSettingsFromEnv } from './cis-reconciliation';
import type { ComplianceReport } from './compliance-types';

const A = '111111111111';
const NOW = new Date('2026-11-20T00:00:00.000Z');
const DB = `arn:aws:rds:us-west-2:${A}:db:analytics-prod`;
const OTHER_DB = `arn:aws:rds:us-west-2:${A}:db:other`;

const exception = (overrides: Partial<ComplianceException> = {}): ComplianceException => ({
  id: 'EXC-1',
  control: 'RDS.2',
  resource: DB,
  reason: 'Read by the website cluster from outside the VPC',
  owner: 'data-platform',
  approvedBy: 'security',
  approvedOn: '2026-11-01',
  expiresOn: '2027-05-01',
  ...overrides,
});

const json = (...entries: unknown[]) => JSON.stringify(entries);

describe('parseExceptions', () => {
  it('is empty when unset', () => {
    expect(parseExceptions(undefined)).toEqual([]);
    expect(parseExceptions('  ')).toEqual([]);
  });

  it('reads a valid exception', () => {
    expect(parseExceptions(json(exception()))).toEqual([exception()]);
  });

  it.each([
    ['not JSON', '{', 'not valid JSON'],
    ['not an array', '{}', 'JSON array'],
    ['a missing field', json({ ...exception(), owner: '' }), 'owner is required'],
    ['an unknown control', json(exception({ control: 'S3.99' })), 'not a CIS v3.0.0 control'],
    ['a bad date', json(exception({ expiresOn: '2027-02-30' })), 'expiresOn must be a date'],
    ['expiry before approval', json(exception({ expiresOn: '2026-10-01' })), 'must follow'],
    ['more than a year', json(exception({ expiresOn: '2027-11-02' })), 'more than 365 days'],
    ['a duplicate id', json(exception(), exception({ resource: OTHER_DB })), 'duplicate id'],
    ['a duplicate resource', json(exception(), exception({ id: 'EXC-2' })), "another exception's"],
  ])('rejects %s', (_name, value, message) => {
    expect(() => parseExceptions(value)).toThrow(message);
  });

  it('fails the settings, so reconciliation never publishes on a bad list', () => {
    expect(() =>
      reconciliationSettingsFromEnv({
        RECONCILIATION_SECURITY_HUB_ROLE_ARN: 'arn:x',
        RECONCILIATION_EXCEPTIONS: json(exception({ approvedBy: '' })),
      })
    ).toThrow('approvedBy is required');
  });
});

describe('ExceptionIndex', () => {
  it('matches only its control and resource, while active', () => {
    const index = new ExceptionIndex([exception()], NOW);

    expect(index.match('RDS.2', DB)?.id).toBe('EXC-1');
    expect(index.match('RDS.2', OTHER_DB)).toBeUndefined();
    expect(index.match('EC2.53', DB)).toBeUndefined();
    expect(index.match('RDS.2', undefined)).toBeUndefined();
  });

  it('stops matching from the start of expiresOn', () => {
    const index = new ExceptionIndex([exception({ expiresOn: '2026-11-20' })], NOW);

    expect(index.match('RDS.2', DB)).toBeUndefined();
    expect(index.expiredFor('RDS.2', DB)?.id).toBe('EXC-1');
  });

  it('reports each state', () => {
    const index = new ExceptionIndex(
      [
        exception(),
        exception({ id: 'SOON', resource: 'r-soon', expiresOn: '2026-12-01' }),
        exception({ id: 'GONE', resource: 'r-gone', expiresOn: '2026-11-19' }),
        exception({ id: 'FIXED', resource: 'r-fixed' }),
      ],
      NOW
    );
    index.match('RDS.2', DB);
    index.match('RDS.2', 'r-soon');

    expect(index.statuses().map((s) => [s.id, s.state, s.matchedFindings])).toEqual([
      ['EXC-1', 'ACTIVE', 1],
      ['SOON', 'EXPIRING_SOON', 1],
      ['GONE', 'EXPIRED', 0],
      ['FIXED', 'UNUSED', 0],
    ]);
    expect(index.statuses()[0].requirement).toBe('2.3.3');
  });
});

describe('reconcile with exceptions', () => {
  const report: ComplianceReport = {
    framework: 'CIS_AWS_FOUNDATIONS',
    generatedAt: NOW.toISOString(),
    summary: {} as ComplianceReport['summary'],
    controls: [],
  };
  const rds = (resourceId: string, status: string, region = 'us-west-2') => ({
    controlId: 'RDS.2',
    accountId: A,
    region,
    status,
    resourceId,
  });
  const config = (exceptions: ComplianceException[]) => ({
    minAgreementDays: 5,
    allowlist: new Set(['2.3.3']),
    exceptions,
  });
  const run = (findings: ReturnType<typeof rds>[], exceptions: ComplianceException[]) =>
    reconcile(report, findings, null, config(exceptions), NOW);
  const req233 = (record: ReturnType<typeof run>) =>
    record.requirements.find((r) => r.requirement === '2.3.3')!;

  it('publishes EXCEPTION when the only failures are excepted', () => {
    const out = req233(run([rds(DB, 'FAILED'), rds(OTHER_DB, 'PASSED')], [exception()]));

    expect(out.securityHubStatus).toBe('PASSED');
    expect(out.publishedStatus).toBe('EXCEPTION');
    expect(out.exceptionIds).toEqual(['EXC-1']);
    expect(out.failing).toEqual([]);
  });

  it('still fails on any failure the exception does not cover', () => {
    const out = req233(run([rds(DB, 'FAILED'), rds(OTHER_DB, 'FAILED')], [exception()]));

    expect(out.publishedStatus).toBe('FAIL');
    expect(out.exceptionIds).toEqual(['EXC-1']);
    expect(out.failing).toEqual([{ accountId: A, regions: ['us-west-2'], findings: 1 }]);
  });

  it('fails again once the exception expires', () => {
    const record = run([rds(DB, 'FAILED')], [exception({ expiresOn: '2026-11-20' })]);

    expect(req233(record).publishedStatus).toBe('FAIL');
    expect(record.exceptions?.[0].state).toBe('EXPIRED');
  });

  it('publishes EXCEPTION even when every finding is excepted', () => {
    expect(req233(run([rds(DB, 'FAILED')], [exception()])).publishedStatus).toBe('EXCEPTION');
  });

  it('keeps Security Hub missing data blocking', () => {
    const out = req233(
      run([rds(DB, 'FAILED'), rds(OTHER_DB, 'NOT_AVAILABLE', 'us-east-1')], [exception()])
    );

    expect(out.blockedBy).toContain('SECURITY_HUB_NO_DATA');
  });

  it('restarts stability when the published status changes from PASS to EXCEPTION', () => {
    const previous = {
      ...run([rds(OTHER_DB, 'PASSED')], []),
      generatedAt: '2026-11-19T22:00:00.000Z',
    };
    previous.requirements = previous.requirements.map((r) =>
      r.requirement === '2.3.3' ? { ...r, stableSince: '2026-11-01T00:00:00.000Z' } : r
    );

    const out = req233(
      reconcile(report, [rds(DB, 'FAILED')], previous, config([exception()]), NOW)
    );

    expect(out.publishedStatus).toBe('EXCEPTION');
    expect(out.stableSince).toBe(NOW.toISOString());
  });
});
