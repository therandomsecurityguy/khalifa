import type { Request, Response } from 'express';

const listDataAssets = jest.fn();
const getDataAsset = jest.fn();
const dataReaderRows = jest.fn();
const listDataScanCoverage = jest.fn();
const getDataScanCoverage = jest.fn();
const getDataLocations = jest.fn();
const getOpenIssuesByRule = jest.fn();

jest.mock('@khalifa/risk-engine', () => ({
  ...jest.requireActual('@khalifa/risk-engine'),
  DynamoDBIssueRepository: jest.fn().mockImplementation(() => ({ getOpenIssuesByRule })),
}));
jest.mock('../services/api-dependencies', () => ({
  getApiNeptuneClient: () => ({
    listDataAssets,
    getDataAsset,
    dataReaderRows,
    listDataScanCoverage,
    getDataScanCoverage,
    getDataLocations,
  }),
}));

import { getDataAsset as getDataAssetRoute, getDataSecurity } from '../routes/data-security';
import { NeptuneClient } from '../services/neptune-client';

const BUCKET = 'arn:aws:s3:::payroll-exports';
const FUNCTION = 'arn:aws:lambda:us-west-2:111122223333:function:billing';
const TABLE = 'arn:aws:dynamodb:us-west-2:111122223333:table/customers';

function call() {
  const res: any = { statusCode: 200 };
  res.status = jest.fn((code: number) => {
    res.statusCode = code;
    return res;
  });
  res.json = jest.fn((body: unknown) => {
    res.body = body;
    return res;
  });
  return { req: {} as Request, res: res as Response & { statusCode: number; body: any } };
}

function finding(overrides: Record<string, unknown> = {}) {
  return {
    dataTypes: ['email', 'aws_secret_key'],
    secretCount: 2,
    sampleSize: 40,
    skippedKms: 1,
    confidence: 0.9,
    classification: 'secret',
    engine: 'regex',
    scannedAt: '2026-11-09T04:00:00.000Z',
    ...overrides,
  };
}

function asset(overrides: Record<string, unknown> = {}) {
  return {
    id: BUCKET,
    label: 'S3Bucket',
    name: 'payroll-exports',
    accountId: '111122223333',
    env: 'prod',
    isPublic: true,
    encrypted: true,
    tagClassification: null,
    finding: finding(),
    ...overrides,
  };
}

function issue(overrides: Record<string, unknown> = {}) {
  return {
    id: 'issue-1',
    ruleId: 'RULE-011',
    severity: 'critical',
    riskScore: 92,
    resourcesInvolved: [{ resourceId: BUCKET, resourceType: 'S3Bucket', resourceName: 'payroll' }],
    metadata: {},
    ...overrides,
  };
}

describe('getDataSecurity', () => {
  beforeEach(() => {
    listDataAssets.mockReset();
    getOpenIssuesByRule.mockReset().mockResolvedValue([]);
    listDataScanCoverage.mockReset().mockResolvedValue({ items: [], truncated: false });
  });

  it('reports how every bucket was scanned, dropping unknown engines', async () => {
    listDataAssets.mockResolvedValue({ items: [asset()], truncated: false });
    const scan = (id: string, engine: string, extra: Record<string, string> = {}) => ({
      id,
      type: 'S3Bucket',
      name: id.split(':::')[1],
      accountId: '111122223333',
      engine,
      failedEngine: '',
      errorType: '',
      checkedAt: '2026-11-12T04:00:00.000Z',
      ...extra,
    });
    const fn = 'arn:aws:lambda:us-west-2:111122223333:function:api';
    listDataScanCoverage.mockResolvedValue({
      items: [
        scan(BUCKET, 'regex'),
        scan('arn:aws:s3:::user-uploads', 'macie', { checkedAt: '2026-11-13T04:00:00.000Z' }),
        scan('arn:aws:s3:::build-cache', 'none'),
        scan('arn:aws:s3:::locked', 'failed', { failedEngine: 'macie', errorType: 'throttled' }),
        scan('arn:aws:s3:::odd', 'constructor'),
        scan('arn:aws:s3:::legacy', 'failed', { errorType: 'not-a-type' }),
        // Checked later by the collector; the last scan stays the bucket scan's.
        scan(fn, 'regex', {
          type: 'LambdaFunction',
          name: 'api',
          checkedAt: '2026-11-13T20:00:00.000Z',
        }),
      ],
      truncated: false,
    });
    const { req, res } = call();
    await getDataSecurity(req, res);

    expect(res.body.assets[0].scannedBy).toBe('regex');
    const item = (id: string, name: string, extra = {}) => ({
      id,
      name,
      accountId: '111122223333',
      ...extra,
    });
    expect(res.body.coverage).toEqual({
      total: 5,
      counts: { macie: 1, regex: 1, none: 1, failed: 2 },
      checkedAt: '2026-11-13T04:00:00.000Z',
      macie: {
        scanned: { count: 1, items: [item('arn:aws:s3:::user-uploads', 'user-uploads')] },
        failed: {
          count: 1,
          items: [item('arn:aws:s3:::locked', 'locked', { errorType: 'throttled' })],
        },
      },
      regex: {
        scanned: { count: 1, items: [item(BUCKET, BUCKET.split(':::')[1])] },
        failed: { count: 0, items: [] },
        functions: { count: 1, items: [item(fn, 'api')] },
      },
      notScanned: { count: 1, items: [item('arn:aws:s3:::build-cache', 'build-cache')] },
      truncated: false,
    });
  });

  it('summarizes data types, alerts and attack paths', async () => {
    listDataAssets.mockResolvedValue({
      items: [
        asset(),
        asset({
          id: FUNCTION,
          label: 'LambdaFunction',
          finding: finding({ dataTypes: ['email'] }),
        }),
        asset({
          id: TABLE,
          label: 'DynamoDBTable',
          tagClassification: 'restricted',
          finding: null,
        }),
      ],
      truncated: false,
    });
    getOpenIssuesByRule.mockImplementation(async (ruleId: string) => {
      if (ruleId === 'RULE-011') return [issue()];
      if (ruleId === 'RULE-001') {
        return [
          issue({
            id: 'issue-2',
            ruleId: 'RULE-001',
            severity: 'high',
            riskScore: 70,
            resourcesInvolved: [
              {
                resourceId: 'arn:aws:ec2:us-west-2:111122223333:instance/i-1',
                resourceType: 'Ec2Instance',
              },
              { resourceId: BUCKET, resourceType: 'S3Bucket', resourceName: 'payroll' },
            ],
          }),
        ];
      }
      return [];
    });

    const { req, res } = call();
    await getDataSecurity(req, res);

    expect(res.statusCode).toBe(200);
    expect(res.body.dataTypes).toEqual([
      {
        type: 'email',
        category: 'pii',
        sensitivity: 'medium',
        frameworks: ['GDPR', 'CCPA'],
        assets: 2,
      },
      {
        type: 'aws_secret_key',
        category: 'secrets',
        sensitivity: 'high',
        frameworks: [],
        assets: 1,
      },
    ]);
    expect(res.body.alerts).toEqual({
      bySeverity: { critical: 1, high: 1, medium: 0, low: 0 },
    });
    expect(res.body.assets[2]).toMatchObject({ tagClassification: 'restricted', finding: null });
    expect(res.body.issuesUnavailable).toBe(false);
  });

  it('drops unknown data types, classifications and engines', async () => {
    listDataAssets.mockResolvedValue({
      items: [
        asset({
          tagClassification: '<script>',
          finding: finding({
            dataTypes: [
              'email',
              'email',
              'constructor',
              '__proto__',
              'toString',
              'password=hunter2',
            ],
            classification: 'top-secret',
            engine: 'custom',
            confidence: 7,
          }),
        }),
      ],
      truncated: false,
    });

    const { req, res } = call();
    await getDataSecurity(req, res);

    const [only] = res.body.assets;
    expect(only.tagClassification).toBeNull();
    expect(only.finding).toMatchObject({
      dataTypes: ['email'],
      classification: null,
      engine: null,
      confidence: 1,
    });
    expect(res.body.dataTypes).toEqual([
      {
        type: 'email',
        category: 'pii',
        sensitivity: 'medium',
        frameworks: ['GDPR', 'CCPA'],
        assets: 1,
      },
    ]);
    expect(JSON.stringify(res.body)).not.toContain('hunter2');
  });

  it('returns only the documented fields', async () => {
    listDataAssets.mockResolvedValue({
      items: [{ ...asset(), rawLog: 'internal', finding: { ...finding(), sample: 'AKIA…' } }],
      truncated: true,
    });
    getOpenIssuesByRule.mockResolvedValue([
      issue({ remediationHint: 'internal', pathSummary: [{ internal: true }] }),
    ]);

    const { req, res } = call();
    await getDataSecurity(req, res);

    const [only] = res.body.assets;
    expect(Object.keys(only).sort()).toEqual(
      [
        'accountId',
        'encrypted',
        'env',
        'finding',
        'id',
        'isPublic',
        'name',
        'scannedBy',
        'tagClassification',
        'type',
      ].sort()
    );
    expect(Object.keys(only.finding).sort()).toEqual(
      [
        'classification',
        'confidence',
        'dataTypes',
        'engine',
        'sampleSize',
        'scannedAt',
        'secretCount',
        'skippedKms',
      ].sort()
    );
    expect(Object.keys(res.body.alerts)).toEqual(['bySeverity']);
    expect(JSON.stringify(res.body)).not.toContain('internal');
    expect(res.body.truncated).toBe(true);
  });

  it('counts each issue once and ignores unknown severities', async () => {
    listDataAssets.mockResolvedValue({ items: [], truncated: false });
    getOpenIssuesByRule.mockImplementation(async (ruleId: string) =>
      ruleId === 'RULE-011' ? [issue(), issue(), issue({ id: 'odd', severity: 'urgent' })] : []
    );

    const { req, res } = call();
    await getDataSecurity(req, res);

    expect(res.body.alerts.bySeverity.critical).toBe(1);
  });

  it('keeps the page up when issue lookups fail', async () => {
    listDataAssets.mockResolvedValue({ items: [asset()], truncated: false });
    getOpenIssuesByRule.mockRejectedValue(new Error('throttled'));
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});

    const { req, res } = call();
    await getDataSecurity(req, res);
    warn.mockRestore();

    expect(res.statusCode).toBe(200);
    expect(res.body.issuesUnavailable).toBe(true);
    expect(res.body.assets).toHaveLength(1);
  });

  it('returns a generic 500 without internal detail', async () => {
    listDataAssets.mockRejectedValue(new Error('timeout at /app/dist/neptune-client.js:42'));
    const log = jest.spyOn(console, 'error').mockImplementation(() => {});

    const { req, res } = call();
    await getDataSecurity(req, res);
    log.mockRestore();

    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({ code: 'INTERNAL_ERROR', message: 'Failed to load data security' });
  });
});

describe('NeptuneClient.listDataAssets', () => {
  function row(entries: Record<string, unknown>) {
    return new Map<unknown, unknown>(Object.entries(entries));
  }

  function graph(findings: unknown[], tagged: unknown[]) {
    const execute = jest.fn().mockResolvedValueOnce(findings).mockResolvedValueOnce(tagged);
    return new NeptuneClient(
      { endpoint: 'cluster.example.com' },
      { runtime: { execute, close: jest.fn() } }
    );
  }

  const bucket = {
    id: BUCKET,
    label: 'S3Bucket',
    name: 'payroll-exports',
    account: '111122223333',
    env: 'prod',
    public: true,
    encrypted: 'true',
    tag: 'restricted',
  };

  it('attaches a finding to its tagged asset and parses its fields safely', async () => {
    const client = graph(
      [
        row({
          types: JSON.stringify(['email', 7]),
          secrets: '-3',
          samples: 40,
          skipped: 'NaN',
          confidence: 0.8,
          classification: 'restricted',
          engine: 'regex',
          scanned: '2026-11-09T04:00:00.000Z',
          asset: [row(bucket)],
        }),
        row({
          types: 'not json',
          asset: [row({ ...bucket, id: FUNCTION, label: 'LambdaFunction' })],
        }),
        row({ types: '[]', asset: [] }),
      ],
      [row(bucket)]
    );

    const { items, truncated } = await client.listDataAssets(10);

    expect(truncated).toBe(false);
    expect(items).toHaveLength(2);
    expect(items[0]).toMatchObject({
      id: BUCKET,
      isPublic: true,
      encrypted: true,
      tagClassification: 'restricted',
      finding: { dataTypes: ['email'], secretCount: 0, sampleSize: 40, skippedKms: 0 },
    });
    expect(items[1]).toMatchObject({ id: FUNCTION, finding: { dataTypes: [] } });
  });

  it('flags a capped result as truncated', async () => {
    const client = graph([], [row(bucket), row({ ...bucket, id: TABLE })]);
    const { items, truncated } = await client.listDataAssets(1);
    expect(items).toHaveLength(1);
    expect(truncated).toBe(true);
  });
});

function readerRow(actions: string[], resources: string[], effect = 'Allow') {
  return {
    principal: {
      id: 'arn:aws:iam::111122223333:role/etl',
      label: 'IamRole',
      name: 'etl',
      admin: false,
    },
    policy: { type: 'inline', arn: '', name: 'read-exports' },
    statement: {
      id: `${effect}-${actions.join()}`,
      effect,
      actions: JSON.stringify(actions),
      notActions: null,
      resources: JSON.stringify(resources),
      notResources: null,
      conditional: false,
    },
  };
}

describe('getDataAsset', () => {
  const detail = (arn: string) => {
    const { res } = call();
    return { req: { params: { arn } } as unknown as Request<{ arn: string }>, res };
  };

  beforeEach(() => {
    getDataAsset.mockReset().mockResolvedValue(asset({ tagClassification: 'restricted' }));
    getDataScanCoverage.mockReset().mockResolvedValue('regex');
    getDataLocations.mockReset().mockResolvedValue(null);
    dataReaderRows.mockReset().mockResolvedValue({ rows: [], truncated: false });
    getOpenIssuesByRule.mockReset().mockResolvedValue([]);
  });

  it('rejects anything but an S3 bucket or Lambda function ARN', async () => {
    for (const arn of [TABLE, 'g.V().drop()', 'arn:aws:s3:::Bad_Bucket', `${BUCKET}/key`]) {
      const { req, res } = detail(arn);
      await getDataAssetRoute(req, res);
      expect(res.statusCode).toBe(400);
    }
    expect(getDataAsset).not.toHaveBeenCalled();
  });

  it('returns 404 for an unknown asset or one with nothing sensitive', async () => {
    getDataAsset.mockResolvedValueOnce(null);
    const missing = detail(BUCKET);
    await getDataAssetRoute(missing.req, missing.res);
    expect(missing.res.statusCode).toBe(404);

    getDataAsset.mockResolvedValueOnce(asset({ finding: null, tagClassification: null }));
    const clean = detail(BUCKET);
    await getDataAssetRoute(clean.req, clean.res);
    expect(clean.res.statusCode).toBe(404);
  });

  it('describes the finding, its issues, tag gap and who can read the objects', async () => {
    getOpenIssuesByRule.mockImplementation(async (ruleId: string) =>
      ruleId === 'RULE-011'
        ? [
            issue(),
            issue({
              id: 'issue-other',
              resourcesInvolved: [{ resourceId: FUNCTION, resourceType: 'LambdaFunction' }],
            }),
          ]
        : []
    );
    dataReaderRows.mockResolvedValue({
      rows: [readerRow(['s3:GetObject'], [`${BUCKET}/*`]), readerRow(['s3:ListBucket'], [BUCKET])],
      truncated: false,
    });
    const { req, res } = detail(BUCKET);
    await getDataAssetRoute(req, res);

    expect(res.statusCode).toBe(200);
    expect(dataReaderRows).toHaveBeenCalledWith('111122223333', 20_000);
    expect(res.body.dataTypes.map((type: { type: string }) => type.type)).toEqual([
      'email',
      'aws_secret_key',
    ]);
    expect(res.body.issues.map((alert: { id: string }) => alert.id)).toEqual(['issue-1']);
    expect(Object.keys(res.body.issues[0]).sort()).toEqual(
      ['assetName', 'assetType', 'id', 'riskScore', 'ruleId', 'severity', 'title'].sort()
    );
    expect(res.body.tagGap).toBe('under-classified');
    expect(res.body.asset.scannedBy).toBe('regex');
    expect(res.body.stale).toBe(true);
    expect(res.body.readers.items).toEqual([
      expect.objectContaining({ id: 'arn:aws:iam::111122223333:role/etl', type: 'role' }),
    ]);
  });

  it('returns the stored locations only for a scanned asset and within the size cap', async () => {
    const stored = JSON.stringify([{ ref: 'exports/2026.csv', piiTypes: ['email'], count: 3 }]);
    getDataLocations.mockResolvedValue(stored);
    const scanned = detail(BUCKET);
    await getDataAssetRoute(scanned.req, scanned.res);
    expect(getDataLocations).toHaveBeenCalledWith(BUCKET);
    expect(scanned.res.body.locations).toBe(stored);

    getDataLocations.mockResolvedValue('x'.repeat(16_385));
    const oversized = detail(BUCKET);
    await getDataAssetRoute(oversized.req, oversized.res);
    expect(oversized.res.body.locations).toBeNull();

    getDataLocations.mockResolvedValue(stored);
    getDataAsset.mockResolvedValue(asset({ finding: null, tagClassification: 'secret' }));
    const tagged = detail(BUCKET);
    await getDataAssetRoute(tagged.req, tagged.res);
    expect(tagged.res.body.locations).toBeNull();
  });

  it('keeps the page when the reader lookup fails, without leaking the error', async () => {
    dataReaderRows.mockRejectedValue(new Error('Neptune timeout at ws://internal:8182'));
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const { req, res } = detail(BUCKET);
    await getDataAssetRoute(req, res);

    expect(res.statusCode).toBe(200);
    expect(res.body.readers).toEqual({ items: [], truncated: false, unavailable: true });
    expect(JSON.stringify(res.body)).not.toContain('internal');
    warn.mockRestore();
  });

  it('returns a generic 500 when the asset lookup fails', async () => {
    getDataAsset.mockRejectedValue(new Error('ws://internal:8182 refused'));
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const { req, res } = detail(BUCKET);
    await getDataAssetRoute(req, res);

    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({ code: 'INTERNAL_ERROR', message: 'Failed to load data asset' });
    error.mockRestore();
  });
});
