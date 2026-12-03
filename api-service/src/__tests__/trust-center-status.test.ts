import type { Request, Response } from 'express';
import type { ReconciliationRecord, RequirementReconciliation } from '@khalifa/risk-engine';
import {
  getTrustCenterStatus,
  setTrustCenterStatusStoresForTests,
  trustCenterStatusFrom,
} from '../routes/trust-center-status';
import { publishableFrom } from '../routes/trust-center';

const NOW = new Date('2026-11-30T12:00:00Z');
const A = '111111111111';

function cis(requirement: string, overrides: Partial<RequirementReconciliation> = {}) {
  return {
    requirement,
    securityHubControls: [],
    khalifaStatus: null,
    khalifaScope: 'none',
    counts: {},
    disagreements: [],
    agreeingSince: null,
    agreementDays: 0,
    securityHubStatus: 'PASSED',
    publishedStatus: 'PASS',
    exceptionIds: [],
    failing: [],
    securityHubNoData: 0,
    securityHubNotEvaluated: 0,
    khalifaFailuresFilled: 0,
    stableSince: '2026-11-20T00:00:00.000Z',
    stableDays: 10,
    allowlisted: true,
    publishable: true,
    blockedBy: [],
    ...overrides,
  } as RequirementReconciliation;
}

function record(
  requirements: RequirementReconciliation[],
  overrides: Partial<ReconciliationRecord> = {}
): ReconciliationRecord {
  return {
    framework: 'CIS_RECONCILIATION',
    generatedAt: '2026-11-30T11:00:00.000Z',
    status: 'OK',
    khalifaReportGeneratedAt: null,
    minAgreementDays: 5,
    securityHubFindingsRead: 1,
    requirements,
    ...overrides,
  };
}

const baseline = new Map([['KH-VULN-1', 'PASS' as const]]);
// ISO A.8.8 cites CIS 2.3.2 and KH-VULN-1.
const a88 = (out: ReturnType<typeof trustCenterStatusFrom>) =>
  out.requirements.find((r) => r.framework === 'ISO27001' && r.requirement === 'A.8.8')!;

describe('trustCenterStatusFrom', () => {
  it('passes a requirement whose every control is published', () => {
    const out = a88(trustCenterStatusFrom(record([cis('2.3.2')]), baseline, NOW));

    expect(out.status).toBe('PASS');
    expect(out.controls.map((c) => [c.id, c.source, c.state])).toEqual([
      ['2.3.2', 'CIS', 'PASS'],
      ['KH-VULN-1', 'BASELINE', 'PASS'],
    ]);
  });

  it('shows why a CIS control is held back, and where it fails', () => {
    const failing = [{ accountId: A, regions: ['us-east-1', 'us-west-2'], findings: 3 }];
    const out = a88(
      trustCenterStatusFrom(
        record([
          cis('2.3.2', {
            securityHubStatus: 'FAILED',
            publishedStatus: 'FAIL',
            allowlisted: false,
            publishable: false,
            blockedBy: ['NOT_ALLOWLISTED'],
            failing,
          }),
        ]),
        baseline,
        NOW
      )
    );

    expect(out.status).toBe('BLOCKED');
    expect(out.controls[0]).toMatchObject({
      state: 'NOT_PUBLISHABLE',
      currentStatus: 'FAIL',
      blockedBy: ['NOT_ALLOWLISTED'],
      failing,
    });
  });

  it('carries an exception through to the requirement', () => {
    const out = a88(
      trustCenterStatusFrom(
        record([cis('2.3.2', { publishedStatus: 'EXCEPTION', exceptionIds: ['EXC-1'] })]),
        baseline,
        NOW
      )
    );

    expect(out.status).toBe('EXCEPTION');
    expect(out.controls[0].exceptionIds).toEqual(['EXC-1']);
  });

  it('blocks on a baseline control that is manual or missing', () => {
    expect(
      a88(trustCenterStatusFrom(record([cis('2.3.2')]), new Map(), NOW)).controls[1].state
    ).toBe('NO_RESULT');
    expect(
      a88(
        trustCenterStatusFrom(
          record([cis('2.3.2')]),
          new Map([['KH-VULN-1', 'MANUAL' as const]]),
          NOW
        )
      ).status
    ).toBe('BLOCKED');
  });

  it('marks CIS controls with no reconciliation entry (e.g. CIS 4.x) as NO_RESULT', () => {
    const cc72 = trustCenterStatusFrom(record([]), baseline, NOW).requirements.find(
      (r) => r.requirement === 'CC7.2'
    )!;
    expect(cc72.controls.find((c) => c.id === '4.1')?.state).toBe('NO_RESULT');
  });

  it('uses nothing from a STALE or day-old record, and says so', () => {
    const stale = trustCenterStatusFrom(
      record([cis('2.3.2')], { status: 'STALE', regressionCount: 4 }),
      baseline,
      NOW
    );
    const old = trustCenterStatusFrom(
      record([cis('2.3.2')], { generatedAt: '2026-11-29T00:00:00.000Z' }),
      baseline,
      NOW
    );

    for (const out of [stale, old]) {
      expect(out.status).toBe('STALE');
      expect(a88(out).controls[0].state).toBe('NO_RESULT');
      expect(out.regressionCount).toBe(0);
    }
    expect(trustCenterStatusFrom(null, baseline, NOW).status).toBe('MISSING');
  });

  it('lists every CIS requirement with Security Hub beside Khalifa', () => {
    const out = trustCenterStatusFrom(
      record([
        cis('1.8', {
          khalifaStatus: 'FAIL',
          counts: { DISAGREE: 2 } as RequirementReconciliation['counts'],
          allowlisted: false,
          publishable: false,
          blockedBy: ['NOT_ALLOWLISTED'],
        }),
        cis('9.99'),
      ]),
      baseline,
      NOW
    );

    expect(out.cis).toEqual([
      expect.objectContaining({
        id: '1.8',
        state: 'NOT_PUBLISHABLE',
        currentStatus: 'PASS',
        khalifaStatus: 'FAIL',
        disagreements: 2,
        blockedBy: ['NOT_ALLOWLISTED'],
      }),
    ]);
  });

  it('passes exceptions and regressions through', () => {
    const regressions = [
      {
        requirement: '5.2',
        control: 'EC2.53',
        accountId: A,
        region: 'us-west-2',
        resourceId: 'sg-1',
        reason: 'NEW_FAILURE' as const,
      },
    ];
    const out = trustCenterStatusFrom(
      record([], { regressionCount: 1, regressions, newlyFailing: ['5.2'] }),
      baseline,
      NOW
    );

    expect(out).toMatchObject({ regressionCount: 1, regressions, newlyFailing: ['5.2'] });
  });

  it('agrees with what the trust center publishes', () => {
    const r = record([
      cis('2.3.2', { publishedStatus: 'EXCEPTION' }),
      cis('5.1', { publishedStatus: 'FAIL', securityHubStatus: 'FAILED' }),
      cis('1.12', { publishable: false, blockedBy: ['NOT_STABLE_LONG_ENOUGH'] }),
    ]);
    const statuses = new Map([
      ['KH-VULN-1', 'PASS' as const],
      ['KH-5.1', 'PASS' as const],
      ['KH-5.6', 'FAIL' as const],
    ]);
    const published = new Map(
      publishableFrom(r, NOW, statuses).mappedFrameworks.map((m) => [
        `${m.framework} ${m.requirement}`,
        m.status,
      ])
    );

    for (const b of trustCenterStatusFrom(r, statuses, NOW).requirements) {
      expect([
        b.requirement,
        published.get(`${b.framework} ${b.requirement}`) ?? 'BLOCKED',
      ]).toEqual([b.requirement, b.status]);
    }
  });
});

describe('GET /compliance/reconciliation/status', () => {
  const res = () => {
    const r: any = {
      statusCode: 200,
      status(code: number) {
        this.statusCode = code;
        return this;
      },
      json(payload: unknown) {
        this.body = payload;
        return this;
      },
    };
    return r as Response & { statusCode: number; body: any };
  };
  afterEach(() => setTrustCenterStatusStoresForTests(null, null));

  it('returns 500 when the record cannot be read', async () => {
    setTrustCenterStatusStoresForTests(
      { getLatest: async () => Promise.reject(new Error('x')), save: async () => {} },
      { getLatestReport: async () => null } as never
    );
    const r = res();
    await getTrustCenterStatus({} as Request, r);
    expect(r.statusCode).toBe(500);
  });

  it('still answers when the baseline report is unreadable', async () => {
    setTrustCenterStatusStoresForTests(
      { getLatest: async () => record([cis('2.3.2')]), save: async () => {} },
      { getLatestReport: async () => Promise.reject(new Error('x')) } as never
    );
    const r = res();
    await getTrustCenterStatus({} as Request, r);
    expect(r.statusCode).toBe(200);
    expect(r.body.baselineAvailable).toBe(false);
  });
});
