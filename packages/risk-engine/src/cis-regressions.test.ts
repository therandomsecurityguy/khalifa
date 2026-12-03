import { PublishCommand } from '@aws-sdk/client-sns';
import type { ComplianceException } from './cis-exceptions';
import {
  reconcile,
  runReconciliation,
  type ReconciliationRecord,
  type ShControlFinding,
} from './cis-reconciliation';
import { findingKey, MAX_REGRESSIONS_RECORDED, snsRegressionNotifier } from './cis-regressions';
import type { ComplianceReport } from './compliance-types';

const A = '111111111111';
const B = '222222222222';
const NEW = '999999999999';
const T0 = new Date('2026-11-20T00:00:00.000Z');
const T1 = new Date('2026-11-20T04:00:00.000Z');
const SG = (n: number, account = A) => `arn:aws:ec2:us-west-2:${account}:security-group/sg-${n}`;

const report: ComplianceReport = {
  framework: 'CIS_AWS_FOUNDATIONS',
  generatedAt: T0.toISOString(),
  summary: {} as ComplianceReport['summary'],
  controls: [],
};
const config = { minAgreementDays: 5, allowlist: new Set<string>() };

const sg = (n: number, status: string, account = A): ShControlFinding => ({
  controlId: 'EC2.53',
  accountId: account,
  region: 'us-west-2',
  status,
  resourceId: SG(n, account),
});

const first = (findings: ShControlFinding[], c: typeof config = config) =>
  reconcile(report, findings, null, c, T0);
const second = (
  previous: ReconciliationRecord,
  findings: ShControlFinding[],
  c: typeof config & { exceptions?: ComplianceException[] } = config
) => reconcile(report, findings, previous, c, T1);

describe('regressions', () => {
  it('reports nothing on the first run, and records the failing set', () => {
    const record = first([sg(1, 'FAILED'), sg(2, 'PASSED')]);

    expect(record.regressionBaseline).toBeNull();
    expect(record.regressionCount).toBe(0);
    expect(record.failingFindingKeys).toEqual([findingKey(sg(1, 'FAILED'))]);
    expect(record.securityHubAccounts).toEqual([A]);
  });

  it('reports a finding that starts failing, with its resource', () => {
    const record = second(first([sg(1, 'FAILED'), sg(2, 'PASSED')]), [
      sg(1, 'FAILED'),
      sg(2, 'FAILED'),
    ]);

    expect(record.regressionBaseline).toBe(T0.toISOString());
    expect(record.regressions).toEqual([
      {
        requirement: '5.2',
        control: 'EC2.53',
        accountId: A,
        region: 'us-west-2',
        resourceId: SG(2),
        reason: 'NEW_FAILURE',
      },
    ]);
  });

  it('does not report a failure that only went missing for a run', () => {
    const before = first([sg(1, 'FAILED')]);
    const gap = second(before, [sg(1, 'NOT_AVAILABLE')]);
    const back = reconcile(report, [sg(1, 'FAILED')], gap, config, T1);

    expect(gap.failingFindingKeys).toEqual(before.failingFindingKeys);
    expect(back.regressionCount).toBe(0);
  });

  it('reports a failure again after Security Hub passed it in between', () => {
    const fixed = second(first([sg(1, 'FAILED')]), [sg(1, 'PASSED')]);
    const reopened = reconcile(report, [sg(1, 'FAILED')], fixed, config, T1);

    expect(reopened.regressionCount).toBe(1);
  });

  it('ignores a newly onboarded account', () => {
    const record = second(first([sg(1, 'PASSED')]), [sg(1, 'PASSED'), sg(5, 'FAILED', NEW)]);

    expect(record.regressionCount).toBe(0);
    expect(record.securityHubAccounts).toEqual([A, NEW]);
  });

  it('labels a failure whose exception expired', () => {
    const exception: ComplianceException = {
      id: 'EXC-1',
      control: 'EC2.53',
      resource: SG(1),
      reason: 'r',
      owner: 'o',
      approvedBy: 'a',
      approvedOn: '2026-11-01',
      expiresOn: '2026-11-20',
    };
    const before = reconcile(
      report,
      [sg(1, 'FAILED')],
      null,
      { ...config, exceptions: [{ ...exception, expiresOn: '2026-12-01' }] },
      T0
    );
    const record = second(before, [sg(1, 'FAILED')], { ...config, exceptions: [exception] });

    expect(before.failingFindingKeys).toEqual([]);
    expect(record.regressions?.[0].reason).toBe('EXCEPTION_EXPIRED');
  });

  it('caps the list but keeps the exact count', () => {
    const many = Array.from({ length: MAX_REGRESSIONS_RECORDED + 5 }, (_, n) => sg(n, 'FAILED'));
    const record = second(first([sg(0, 'PASSED')]), many);

    expect(record.regressionCount).toBe(MAX_REGRESSIONS_RECORDED + 5);
    expect(record.regressions).toHaveLength(MAX_REGRESSIONS_RECORDED);
  });

  it('lists requirements that moved from published PASS to FAIL', () => {
    const iam = (status: string, account: string): ShControlFinding => ({
      controlId: 'IAM.15',
      accountId: account,
      region: 'us-west-2',
      status,
    });
    const record = second(first([iam('PASSED', A), iam('PASSED', B)]), [
      iam('PASSED', A),
      iam('FAILED', B),
    ]);

    expect(record.newlyFailing).toEqual(['1.8']);
    expect(record.regressions?.[0]).toMatchObject({ requirement: '1.8', resourceId: null });
  });
});

describe('runReconciliation and regressions', () => {
  const good = report;

  it('carries the failing set through a STALE run', async () => {
    const before = first([sg(1, 'FAILED')]);
    const stale = await runReconciliation(good, config, {
      readFindings: async () => {
        throw new Error('AccessDenied');
      },
      store: { getLatest: async () => before, save: async () => {} },
      now: () => T1,
    });

    expect(stale.status).toBe('STALE');
    expect(stale.failingFindingKeys).toEqual(before.failingFindingKeys);
    expect(stale.securityHubAccounts).toEqual([A]);
  });

  it('notifies after saving, and survives a notifier failure', async () => {
    const save = jest.fn(async () => {});
    const notify = jest.fn(async () => {
      throw new Error('sns down');
    });
    const record = await runReconciliation(good, config, {
      readFindings: async () => [sg(1, 'FAILED')],
      store: { getLatest: async () => null, save },
      now: () => T0,
      notify,
    });

    expect(save).toHaveBeenCalled();
    expect(notify).toHaveBeenCalledWith(record);
    expect(record.status).toBe('OK');
  });

  it('does not notify when the record could not be saved', async () => {
    const notify = jest.fn();
    await runReconciliation(good, config, {
      readFindings: async () => [sg(1, 'FAILED')],
      store: { getLatest: async () => null, save: async () => Promise.reject(new Error('x')) },
      now: () => T0,
      notify,
    });

    expect(notify).not.toHaveBeenCalled();
  });
});

describe('snsRegressionNotifier', () => {
  const send = jest.fn(async (_command: PublishCommand) => ({}));
  const notify = snsRegressionNotifier('arn:aws:sns:us-west-2:000000000000:issues', { send });
  beforeEach(() => send.mockClear());

  it('stays quiet without regressions', async () => {
    await notify(first([sg(1, 'FAILED')]));
    expect(send).not.toHaveBeenCalled();
  });

  it('publishes one tagged message naming the requirements', async () => {
    await notify(second(first([sg(1, 'PASSED')]), [sg(1, 'FAILED'), sg(2, 'FAILED')]));

    expect(send).toHaveBeenCalledTimes(1);
    const input = send.mock.calls[0][0].input;
    expect(input.Subject).toBe('[khalifa] CIS regression: 2 new failing finding(s) in 5.2');
    expect(input.MessageAttributes?.kind.StringValue).toBe('cis-regression');
    expect(JSON.parse(input.Message!)).toMatchObject({
      kind: 'cis-regression',
      regressionCount: 2,
    });
  });
});
