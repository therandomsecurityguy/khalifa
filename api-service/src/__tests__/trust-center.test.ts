import type { Request, Response } from 'express';
import type {
  PostureTrendStore,
  ReconciliationRecord,
  RequirementReconciliation,
} from '@khalifa/risk-engine';
import {
  MAX_RECORD_AGE_MS,
  getPublishableRequirements,
  publishableFrom,
  publishableSubprocessors,
  setReconciliationStoreForTests,
  setTrendStoreForTests,
  setVendorStoreForTests,
} from '../routes/trust-center';
import { requireTrustCenterSync } from '../middleware/rbac';

const NOW = new Date('2026-10-14T12:00:00Z');

function requirement(overrides: Partial<RequirementReconciliation>): RequirementReconciliation {
  return {
    requirement: '1.8',
    securityHubControls: ['IAM.15'],
    khalifaStatus: 'PASS',
    khalifaScope: 'account',
    counts: {
      AGREE_PASS: 25,
      AGREE_FAIL: 0,
      DISAGREE: 0,
      KHALIFA_AGGREGATE_ONLY: 0,
      KHALIFA_NO_RESULT: 0,
      SH_NO_RESULT: 0,
    },
    disagreements: [],
    agreeingSince: '2026-10-08T19:30:00.000Z',
    agreementDays: 6,
    securityHubStatus: 'PASSED',
    securityHubNoData: 0,
    securityHubNotEvaluated: 0,
    khalifaFailuresFilled: 0,
    stableSince: '2026-10-08T19:30:00.000Z',
    stableDays: 6,
    allowlisted: true,
    publishable: true,
    blockedBy: [],
    ...overrides,
  };
}

function record(overrides: Partial<ReconciliationRecord> = {}): ReconciliationRecord {
  return {
    framework: 'CIS_RECONCILIATION',
    generatedAt: '2026-10-14T11:30:00.000Z',
    status: 'OK',
    khalifaReportGeneratedAt: '2026-10-14T11:30:00.000Z',
    minAgreementDays: 5,
    securityHubFindingsRead: 13722,
    requirements: [requirement({})],
    ...overrides,
  };
}

describe('publishableFrom', () => {
  it('emits a publishable, allowlisted requirement with its control title and section', () => {
    expect(publishableFrom(record(), NOW)).toEqual({
      status: 'OK',
      generatedAt: '2026-10-14T11:30:00.000Z',
      requirements: [
        {
          requirement: '1.8',
          title: expect.any(String),
          section: expect.stringMatching(/^1\. /),
          status: 'PASS',
        },
      ],
      mappedFrameworks: [],
      maxAgeHours: 24,
    });
  });

  it.each([
    ['not publishable', { publishable: false }],
    ['not allowlisted', { allowlisted: false }],
    ['without a Security Hub result', { securityHubStatus: null }],
    ['not a known CIS control', { requirement: '9.99' }],
  ])('drops a requirement %s', (_name, overrides) => {
    const out = publishableFrom(record({ requirements: [requirement(overrides)] }), NOW);
    expect(out.status).toBe('OK');
    expect(out.requirements).toEqual([]);
  });

  it('emits FAIL as FAIL; how to show it is the sync to decide', () => {
    const out = publishableFrom(
      record({ requirements: [requirement({ securityHubStatus: 'FAILED' })] }),
      NOW
    );
    expect(out.requirements[0].status).toBe('FAIL');
  });

  it('publishes EXCEPTION for a failure under an accepted exception', () => {
    const out = publishableFrom(
      record({ requirements: [requirement({ publishedStatus: 'EXCEPTION' })] }),
      NOW
    );
    expect(out.requirements[0].status).toBe('EXCEPTION');
  });

  it('publishes the reference status even where Khalifa disagrees', () => {
    const out = publishableFrom(
      record({
        requirements: [requirement({ khalifaStatus: 'FAIL', securityHubStatus: 'PASSED' })],
      }),
      NOW
    );
    expect(out.requirements[0].status).toBe('PASS');
  });

  it('lists nothing from a STALE record', () => {
    expect(publishableFrom(record({ status: 'STALE' }), NOW)).toEqual({
      status: 'STALE',
      generatedAt: '2026-10-14T11:30:00.000Z',
      requirements: [],
      mappedFrameworks: [],
      maxAgeHours: 24,
    });
  });

  it('treats a record older than a day as STALE', () => {
    const generatedAt = new Date(NOW.getTime() - MAX_RECORD_AGE_MS - 1).toISOString();
    expect(publishableFrom(record({ generatedAt }), NOW).status).toBe('STALE');
  });

  it.each(['2026-10-15T00:00:00.000Z', 'not-a-date'])(
    'treats a generatedAt of %s as STALE',
    (generatedAt) => {
      expect(publishableFrom(record({ generatedAt }), NOW).status).toBe('STALE');
    }
  );

  it('reports MISSING when no record exists', () => {
    expect(publishableFrom(null, NOW)).toEqual({
      status: 'MISSING',
      generatedAt: null,
      requirements: [],
      mappedFrameworks: [],
      maxAgeHours: 24,
    });
  });

  // The public page must never learn which accounts exist or disagree.
  it('carries no account IDs, ARNs, counts or disagreement details', () => {
    const r = requirement({
      disagreements: [{ accountId: '111111111111', khalifa: 'PASS', securityHub: 'FAILED' }],
    });
    const out = JSON.stringify(publishableFrom(record({ requirements: [r] }), NOW));
    expect(out).not.toMatch(/\d{12}|arn:|IAM\.15|disagree|count|agreement/i);
  });
});

function makeRes() {
  const res: any = {
    statusCode: 200,
    body: undefined,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    },
  };
  return res as Response & { statusCode: number; body: any };
}

describe('GET /compliance/reconciliation/publishable', () => {
  beforeEach(() =>
    // Projections read the trend store; without this the route constructs a
    // real DynamoDB client and the credential chain races the test timeout.
    setTrendStoreForTests({
      getSeries: jest.fn().mockResolvedValue([]),
    } as unknown as PostureTrendStore)
  );
  afterEach(() => {
    setReconciliationStoreForTests(null);
    setTrendStoreForTests(null);
  });

  it('returns 500 rather than an empty list when the record cannot be read', async () => {
    setReconciliationStoreForTests({
      getLatest: jest.fn().mockRejectedValue(new Error('AccessDenied')),
      save: jest.fn(),
    });
    const res = makeRes();
    jest.spyOn(console, 'error').mockImplementation(() => {});
    await getPublishableRequirements({} as Request, res);
    expect(res.statusCode).toBe(500);
  });

  it('serves the latest record through publishableFrom', async () => {
    const generatedAt = new Date(Date.now() - 60_000).toISOString();
    setReconciliationStoreForTests({
      getLatest: jest.fn().mockResolvedValue(record({ generatedAt })),
      save: jest.fn(),
    });
    const res = makeRes();
    await getPublishableRequirements({} as Request, res);
    expect(res.body.status).toBe('OK');
    expect(res.body.requirements).toHaveLength(1);
  });

  function thirtyPoints(metric: string, start: number, step: number) {
    return Array.from({ length: 30 }, (_, index) => ({
      metric,
      date: new Date(Date.UTC(2026, 8, 1 + index)).toISOString().slice(0, 10),
      value: start + step * index,
      accountIds: [] as string[],
      recordedAt: new Date().toISOString(),
    }));
  }

  it('attaches projections to an OK response, via the trends forecaster', async () => {
    const generatedAt = new Date(Date.now() - 60_000).toISOString();
    setReconciliationStoreForTests({
      getLatest: jest.fn().mockResolvedValue(record({ generatedAt })),
      save: jest.fn(),
    });
    setTrendStoreForTests({
      getSeries: jest
        .fn()
        .mockImplementation(async (metric: string) =>
          metric === 'openRiskScore' ? thirtyPoints(metric, 900, -2) : []
        ),
    } as never);
    const res = makeRes();
    await getPublishableRequirements({} as Request, res);
    setTrendStoreForTests(null);

    expect(res.body.status).toBe('OK');
    expect(res.body.projections).toEqual([
      expect.objectContaining({
        metric: 'openRiskScore',
        perDay: -2,
        confidence: expect.any(String),
        basisDays: 30,
        horizonDays: 30,
      }),
    ]);
    expect(res.body.projections[0].projectedValue).toBeLessThan(900);
  });

  it('publishes no projections while the record is STALE, and survives unreadable trends', async () => {
    setReconciliationStoreForTests({
      getLatest: jest
        .fn()
        .mockResolvedValue(
          record({ generatedAt: new Date(Date.now() - MAX_RECORD_AGE_MS - 60_000).toISOString() })
        ),
      save: jest.fn(),
    });
    setTrendStoreForTests({
      getSeries: jest.fn().mockRejectedValue(new Error('AccessDenied')),
    } as never);
    const stale = makeRes();
    jest.spyOn(console, 'error').mockImplementation(() => {});
    await getPublishableRequirements({} as Request, stale);
    expect(stale.body.status).toBe('STALE');
    expect(stale.body.projections).toBeUndefined();

    setReconciliationStoreForTests({
      getLatest: jest.fn().mockResolvedValue(record({ generatedAt: new Date().toISOString() })),
      save: jest.fn(),
    });
    const unreadable = makeRes();
    await getPublishableRequirements({} as Request, unreadable);
    setTrendStoreForTests(null);
    expect(unreadable.body.status).toBe('OK');
    expect(unreadable.body.projections).toBeUndefined();
  });
});

describe('requireTrustCenterSync', () => {
  const run = (user: unknown) => {
    const next = jest.fn();
    const res = makeRes();
    requireTrustCenterSync({ user } as Request, res, next);
    return { next, res };
  };

  it('admits the sync service token', () => {
    const { next } = run({
      sub: 's',
      groups: [],
      tokenUse: 'access',
      serviceToken: true,
    });
    expect(next).toHaveBeenCalled();
  });

  it.each([
    [
      'a viewer with a trusted email',
      { sub: 'u', email: 'analyst@example.com', groups: [], tokenUse: 'access' },
    ],
    [
      'a Khalifa admin',
      { sub: 'u', email: 'analyst@example.com', groups: ['khalifa-admin'], tokenUse: 'id' },
    ],
    ['no user', undefined],
  ])('refuses %s', (_name, user) => {
    const { next, res } = run(user);
    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(403);
  });
});

describe('publishableFrom: mapped frameworks', () => {
  // CC9.1 cites KH-2.5, KH-2.8 and KH-2.10; ISO A.8.13 cites the same set.
  const baseline = new Map<string, 'PASS' | 'FAIL'>([
    ['KH-2.5', 'PASS'],
    ['KH-2.8', 'PASS'],
    ['KH-2.10', 'PASS'],
  ]);

  it('publishes a mapped requirement once every mapped control is publishable or assessed', () => {
    const out = publishableFrom(record({ requirements: [] }), NOW, baseline);
    const cc91 = out.mappedFrameworks.find((r) => r.requirement === 'CC9.1');
    expect(cc91).toMatchObject({ framework: 'SOC2', status: 'PASS', section: 'Availability' });
    const a813 = out.mappedFrameworks.find((r) => r.requirement === 'A.8.13');
    expect(a813).toMatchObject({ framework: 'ISO27001', status: 'PASS' });
  });

  it('fails a mapped requirement when any mapped control fails', () => {
    const out = publishableFrom(
      record({ requirements: [] }),
      NOW,
      new Map([
        ['KH-2.5', 'PASS'],
        ['KH-2.8', 'FAIL' as const],
        ['KH-2.10', 'PASS' as const],
      ])
    );
    expect(out.mappedFrameworks.find((r) => r.requirement === 'CC9.1')?.status).toBe('FAIL');
  });

  it('keeps requirements off the page while any mapped control is manual or unevaluated', () => {
    const out = publishableFrom(
      record({ requirements: [] }),
      NOW,
      new Map([
        ['KH-2.5', 'MANUAL' as const],
        ['KH-2.8', 'PASS' as const],
        ['KH-2.10', 'PASS' as const],
      ])
    );
    expect(out.mappedFrameworks).toEqual([]);
  });

  it('gates a CIS-mapped control on reconciliation agreement, not just a stored status', () => {
    // CC6.1 cites 1.5; the stored baseline map alone must not publish it.
    const out = publishableFrom(record({ requirements: [] }), NOW, new Map([['1.5', 'PASS']]));
    expect(out.mappedFrameworks.find((r) => r.requirement === 'CC6.1')).toBeUndefined();

    // Once 1.5 is publishable in the record, CC6.1 publishes too.
    const withCis = publishableFrom(
      record({ requirements: [requirement({ requirement: '1.5', khalifaStatus: 'PASS' })] }),
      NOW,
      new Map([
        ['1.4', 'PASS'],
        ['1.5', 'PASS'],
        ['1.6', 'PASS'],
        ['1.7', 'PASS'],
        ['1.9', 'PASS'],
        ['1.10', 'PASS'],
        ['1.15', 'PASS'],
        ['KH-1.8', 'PASS'],
        ['KH-1.19', 'PASS'],
        ['KH-IAM-1', 'PASS'],
      ])
    );
    expect(withCis.mappedFrameworks.find((r) => r.requirement === 'CC6.1')?.status).toBe('PASS');
    const pci = withCis.mappedFrameworks.find((r) => r.requirement === '8.3');
    expect(pci).toMatchObject({ framework: 'PCI_DSS', status: 'PASS' });
  });

  it('leaves mapped frameworks unpublished when the baseline report is unreadable', () => {
    expect(publishableFrom(record(), NOW).mappedFrameworks).toEqual([]);
  });
});

describe('publishableFrom: monitoring window', () => {
  it('publishes the staleness window the API enforces', () => {
    expect(MAX_RECORD_AGE_MS / (60 * 60 * 1000)).toBe(24);
    expect(publishableFrom(record(), NOW).maxAgeHours).toBe(24);
    expect(publishableFrom(null, NOW).maxAgeHours).toBe(24);
    expect(publishableFrom(record({ status: 'STALE' }), NOW).maxAgeHours).toBe(24);
  });
});

describe('publishableSubprocessors', () => {
  const vendor = (overrides: Record<string, unknown> = {}): never =>
    ({
      id: 'acme',
      name: 'Acme Cloud',
      category: 'cloud',
      purpose: 'Hosting',
      location: 'United States',
      dpaUrl: 'https://example.com/dpa',
      dataClasses: ['PII'],
      owner: 'owner@example.com',
      status: 'active',
      subprocessor: true,
      renewalAt: null,
      reviewCadenceDays: 365,
      lastReviewedAt: null,
      createdAt: '2026-01-01T00:00:00.000Z',
      createdBy: 'admin@example.com',
      updatedAt: '2026-06-01T00:00:00.000Z',
      updatedBy: 'admin@example.com',
      nextReviewAt: null,
      ...overrides,
    }) as never;

  it('publishes only flagged, non-terminated vendors with the four disclosure fields', () => {
    const result = publishableSubprocessors([
      vendor(),
      vendor({
        id: 'other',
        name: 'Other SaaS',
        category: 'saas',
        purpose: 'CRM',
        location: 'EU',
        dpaUrl: null,
      }),
      vendor({ id: 'plain', name: 'Plain Vendor', subprocessor: false }),
      vendor({ id: 'gone', name: 'Gone Vendor', status: 'terminated' }),
    ]);
    expect(result.subprocessors).toEqual([
      {
        name: 'Acme Cloud',
        purpose: 'Hosting',
        location: 'United States',
        dpaUrl: 'https://example.com/dpa',
      },
      { name: 'Other SaaS', purpose: 'CRM', location: 'EU' },
    ]);
    expect(result.subprocessorsLastUpdated).toBe('2026-06-01T00:00:00.000Z');
  });

  it('never carries owner, data classes, ids, renewal, or status', () => {
    const serialized = JSON.stringify(publishableSubprocessors([vendor()]));
    expect(serialized).not.toContain('owner@example.com');
    expect(serialized).not.toContain('PII');
    expect(serialized).not.toContain('"id"');
    expect(serialized).not.toContain('renewal');
    expect(serialized).not.toContain('active');
  });

  it('is a readable empty list when nothing is flagged', () => {
    expect(publishableSubprocessors([vendor({ subprocessor: false })])).toEqual({
      subprocessors: [],
    });
  });

  it('takes the newest register edit as the update time', () => {
    const result = publishableSubprocessors([
      vendor({ updatedAt: '2026-06-01T00:00:00.000Z' }),
      vendor({ id: 'b', name: 'B', updatedAt: '2026-07-02T00:00:00.000Z' }),
    ]);
    expect(result.subprocessorsLastUpdated).toBe('2026-07-02T00:00:00.000Z');
  });
});

describe('GET /compliance/reconciliation/publishable: vendor register feed', () => {
  afterEach(() => {
    setReconciliationStoreForTests(null);
    setTrendStoreForTests(null);
    setVendorStoreForTests(null);
  });

  const vendorEntry = (overrides: Record<string, unknown> = {}): never =>
    ({
      id: 'acme',
      name: 'Acme Cloud',
      category: 'cloud',
      purpose: 'Hosting',
      location: 'United States',
      dpaUrl: 'https://example.com/dpa',
      dataClasses: [],
      owner: 'owner@example.com',
      status: 'active',
      subprocessor: true,
      renewalAt: null,
      reviewCadenceDays: 365,
      lastReviewedAt: null,
      createdAt: '2026-01-01T00:00:00.000Z',
      createdBy: 'admin@example.com',
      updatedAt: '2026-06-01T00:00:00.000Z',
      updatedBy: 'admin@example.com',
      nextReviewAt: null,
      ...overrides,
    }) as never;

  function okStores(): void {
    const generatedAt = new Date(Date.now() - 60_000).toISOString();
    setReconciliationStoreForTests({
      getLatest: jest.fn().mockResolvedValue(record({ generatedAt })),
      save: jest.fn(),
    });
    setTrendStoreForTests({ getSeries: jest.fn().mockResolvedValue([]) } as never);
  }

  it('attaches the register feed to an OK response', async () => {
    okStores();
    const listVendors = jest.fn().mockResolvedValue({ items: [vendorEntry()], truncated: false });
    setVendorStoreForTests({ listVendors } as never);

    const res = makeRes();
    await getPublishableRequirements({} as Request, res);

    expect(listVendors).toHaveBeenCalled();
    expect(res.body.subprocessors).toEqual([
      {
        name: 'Acme Cloud',
        purpose: 'Hosting',
        location: 'United States',
        dpaUrl: 'https://example.com/dpa',
      },
    ]);
    expect(res.body.subprocessorsLastUpdated).toBe('2026-06-01T00:00:00.000Z');
  });

  it('answers 500 rather than a partial list when the register is truncated', async () => {
    okStores();
    setVendorStoreForTests({
      listVendors: jest.fn().mockResolvedValue({ items: [vendorEntry()], truncated: true }),
    } as never);
    jest.spyOn(console, 'error').mockImplementation(() => {});

    const res = makeRes();
    await getPublishableRequirements({} as Request, res);
    expect(res.statusCode).toBe(500);
  });

  it('answers 500 when the register cannot be read', async () => {
    okStores();
    setVendorStoreForTests({
      listVendors: jest.fn().mockRejectedValue(new Error('AccessDenied')),
    } as never);
    jest.spyOn(console, 'error').mockImplementation(() => {});

    const res = makeRes();
    await getPublishableRequirements({} as Request, res);
    expect(res.statusCode).toBe(500);
  });

  it('omits the feed fields on installs without a register', async () => {
    okStores();
    setVendorStoreForTests(null);

    const res = makeRes();
    await getPublishableRequirements({} as Request, res);
    expect(res.body.status).toBe('OK');
    expect(res.body.subprocessors).toBeUndefined();
    expect(res.body.subprocessorsLastUpdated).toBeUndefined();
  });
});
