import type { DataAssetDetail, DataSecurityAsset, DataSecurityFinding } from '@/types';
import {
  dataFixSteps,
  OTHER_TYPE,
  assetTypeLabel,
  assetsByType,
  dataTypeLabel,
  matchesAsset,
  rankAssets,
  scanCoverage,
  type AssetFilters,
} from './data-security';

function finding(overrides: Partial<DataSecurityFinding> = {}): DataSecurityFinding {
  return {
    dataTypes: ['email'],
    secretCount: 0,
    sampleSize: 10,
    skippedKms: 1,
    confidence: 0.9,
    classification: 'restricted',
    engine: 'regex',
    scannedAt: '2026-11-08T04:00:00.000Z',
    ...overrides,
  };
}

function asset(finding: DataSecurityFinding | null): DataSecurityAsset {
  return {
    id: 'arn:aws:s3:::bucket',
    type: 'S3Bucket',
    name: 'bucket',
    accountId: '111122223333',
    env: null,
    isPublic: false,
    encrypted: true,
    tagClassification: null,
    finding,
    scannedBy: null,
  };
}

describe('scanCoverage', () => {
  it('adds up the scans behind the findings and keeps the latest scan', () => {
    expect(
      scanCoverage([
        asset(finding()),
        asset(finding({ engine: 'macie', sampleSize: 5, scannedAt: '2026-11-09T04:00:00.000Z' })),
        asset(finding({ engine: null, scannedAt: 'not a date' })),
        asset(null),
      ])
    ).toEqual({
      macie: 1,
      regex: 1,
      objectsSampled: 25,
      skippedKms: 3,
      lastScan: '2026-11-09T04:00:00.000Z',
    });
  });

  it('has no last scan without findings', () => {
    expect(scanCoverage([asset(null)]).lastScan).toBeNull();
  });
});

describe('labels', () => {
  it('names known types and passes unknown ones through as text', () => {
    expect(dataTypeLabel('ssn')).toBe('US Social Security number');
    expect(dataTypeLabel('toString')).toBe('toString');
    expect(assetTypeLabel('S3Bucket')).toBe('S3');
    expect(assetTypeLabel('constructor')).toBe('constructor');
  });
});

describe('assetsByType', () => {
  it('keeps the largest types and folds the rest into one other slice', () => {
    const typed = (type: string, count: number) =>
      Array.from({ length: count }, () => ({ ...asset(null), type }));
    expect(
      assetsByType(
        [...typed('S3Bucket', 3), ...typed('RdsInstance', 2), ...typed('A', 1), ...typed('B', 1)],
        2
      )
    ).toEqual([
      { type: 'S3Bucket', count: 3 },
      { type: 'RdsInstance', count: 2 },
      { type: OTHER_TYPE, count: 2 },
    ]);
    expect(assetsByType(typed('S3Bucket', 2))).toEqual([{ type: 'S3Bucket', count: 2 }]);
  });
});

describe('ranked assets', () => {
  const named = (name: string, dataTypes: string[] | null) => ({
    ...asset(dataTypes ? finding({ dataTypes }) : null),
    id: `arn:aws:s3:::${name}`,
    name,
  });
  const ranked = rankAssets(
    [
      named('one', ['email']),
      named('both', ['email', 'aws_secret_key', 'unknown']),
      named('unknown-only', ['unknown']),
      named('tagged', null),
    ],
    [
      { type: 'email', category: 'pii', sensitivity: 'medium', frameworks: [], assets: 2 },
      {
        type: 'aws_secret_key',
        category: 'secrets',
        sensitivity: 'high',
        frameworks: [],
        assets: 1,
      },
    ]
  );

  const NONE = { secrets: 0, prompts: 0, ai: 0, pci: 0, financial: 0, pii: 0, phi: 0 };

  it('counts known data types per category and ranks assets by their total', () => {
    expect(ranked.map((row) => [row.name, row.counts, row.total])).toEqual([
      ['both', { ...NONE, secrets: 1, pii: 1 }, 2],
      ['one', { ...NONE, pii: 1 }, 1],
      ['tagged', NONE, 0],
      ['unknown-only', NONE, 0],
    ]);
  });

  it('filters by search, type, data category and exposure', () => {
    const names = (filters: Partial<AssetFilters>) =>
      ranked
        .filter((row) =>
          matchesAsset(row, {
            query: '',
            type: '',
            category: '',
            exposure: '',
            scannedBy: '',
            ...filters,
          })
        )
        .map((row) => row.name);
    expect(names({ query: ' ARN:AWS:S3:::BOTH ' })).toEqual(['both']);
    expect(names({ query: '111122223333' })).toHaveLength(4);
    expect(names({ category: 'secrets' })).toEqual(['both']);
    expect(names({ type: 'RdsInstance' })).toEqual([]);
    expect(names({ exposure: 'private' })).toHaveLength(4);
    expect(names({ exposure: 'public' })).toEqual([]);
    expect(names({ scannedBy: 'macie' })).toEqual([]);
    expect(names({ scannedBy: '' })).toHaveLength(4);
  });
});

describe('dataFixSteps', () => {
  const detail = (overrides: Partial<DataAssetDetail> = {}): DataAssetDetail => ({
    asset: { ...asset(finding({ classification: 'secret' })), isPublic: true, encrypted: false },
    dataTypes: [
      { type: 'aws_secret_key', category: 'secrets', sensitivity: 'high', frameworks: [] },
      { type: 'ssn', category: 'pii', sensitivity: 'high', frameworks: ['GDPR', 'CCPA'] },
    ],
    stale: true,
    tagGap: 'untagged',
    issues: [],
    issuesUnavailable: false,
    readers: null,
    locations: null,
    ...overrides,
  });

  it('puts credentials first, then data, exposure, tagging and staleness', () => {
    const steps = dataFixSteps(detail());
    expect(steps).toHaveLength(6);
    expect(steps[0]).toMatch(/Remove the credentials from the objects/);
    expect(steps[1]).toMatch(/personal, card, bank or health data/);
    expect(steps[2]).toMatch(/Block Public Access/);
    expect(steps[3]).toMatch(/default encryption/);
    expect(steps[4]).toBe(
      'Tag it data_classification=secret so access rules and alerts treat it as sensitive.'
    );
    expect(steps[5]).toMatch(/did not refresh/);
  });

  it('gives function-specific steps and AI-data steps', () => {
    const steps = dataFixSteps(
      detail({
        asset: { ...asset(finding()), type: 'LambdaFunction', isPublic: false },
        dataTypes: [
          { type: 'openai_api_key', category: 'secrets', sensitivity: 'high', frameworks: [] },
          { type: 'pickled_model', category: 'ai', sensitivity: 'high', frameworks: [] },
          {
            type: 'llm_conversation',
            category: 'prompts',
            sensitivity: 'high',
            frameworks: ['GDPR', 'CCPA'],
          },
        ],
        stale: false,
        tagGap: null,
      })
    );
    expect(steps).toEqual([
      expect.stringMatching(/into Secrets Manager/),
      expect.stringMatching(/convert them to safetensors/),
      expect.stringMatching(/customer prompts and completions/),
    ]);
  });
});
