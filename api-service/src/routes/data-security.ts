import type { Request, Response } from 'express';
import { DATA_TYPES, DynamoDBIssueRepository, getRuleById, isDataType } from '@khalifa/risk-engine';
import { getApiNeptuneClient } from '../services/api-dependencies';
import type { DataAssetRecord, DataFindingRecord } from '../services/neptune-client';
import { scanEngine, summarizeCoverage } from '../services/data-coverage';
import { secretReaders, type ReadAccess, type SecretReader } from '../services/secret-readers';
import type {
  DataClassification,
  DataSecurityAlert,
  DataSecurityAsset,
  DataSecurityFinding,
  DataSecurityResponse,
  DataTypeInfo,
  DataTypeSummary,
  Severity,
} from '../types';

const neptuneClient = getApiNeptuneClient();
const issueStore = new DynamoDBIssueRepository();
type Issue = Awaited<ReturnType<DynamoDBIssueRepository['getOpenIssuesByRule']>>[number];
const MAX_ASSETS = 5_000;
const TOP_ALERTS = 10;

// Rules whose findings involve sensitive data.
const DATA_RULES = ['RULE-001', 'RULE-007', 'RULE-008', 'RULE-009', 'RULE-011', 'RULE-012'];

const CLASSIFICATIONS = new Set<string>(['public', 'internal', 'restricted', 'secret']);
const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

function classification(value: string | null): DataClassification | null {
  return value && CLASSIFICATIONS.has(value) ? (value as DataClassification) : null;
}

function engine(value: string | null): DataSecurityFinding['engine'] {
  if (!value) return null;
  const names = value.split(',');
  if (names.includes('macie')) return 'macie';
  if (names.includes('regex')) return 'regex';
  return null;
}

function toFinding(record: DataFindingRecord): DataSecurityFinding {
  return {
    // Only catalogued types leave the API; anything else in the graph is dropped.
    dataTypes: [...new Set(record.dataTypes)].filter(isDataType),
    secretCount: record.secretCount,
    sampleSize: record.sampleSize,
    skippedKms: record.skippedKms,
    confidence: Math.min(1, Math.max(0, record.confidence)),
    classification: classification(record.classification),
    engine: engine(record.engine),
    scannedAt: record.scannedAt,
  };
}

function toDataAsset(record: DataAssetRecord): DataSecurityAsset {
  return {
    id: record.id,
    type: record.label,
    name: record.name || record.id,
    accountId: record.accountId,
    env: record.env,
    isPublic: record.isPublic,
    encrypted: record.encrypted,
    tagClassification: classification(record.tagClassification),
    finding: record.finding ? toFinding(record.finding) : null,
    scannedBy: null,
  };
}

function typeInfo(type: string): DataTypeInfo {
  const { category, sensitivity, frameworks } = DATA_TYPES[type as keyof typeof DATA_TYPES];
  return { type, category, sensitivity, frameworks };
}

function summarizeDataTypes(assets: DataSecurityAsset[]): DataTypeSummary[] {
  const counts = new Map<string, number>();
  for (const asset of assets) {
    for (const type of asset.finding?.dataTypes ?? []) {
      counts.set(type, (counts.get(type) ?? 0) + 1);
    }
  }
  return [...counts.entries()]
    .map(([type, assets]) => ({ ...typeInfo(type), assets }))
    .sort((a, b) => b.assets - a.assets || a.type.localeCompare(b.type));
}

function emptyCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0 };
}

// The data asset an issue is about: one this page lists, else the path's end.
function alertAsset(issue: Issue, assetIds: Set<string>): { name: string; type: string } {
  const resources = issue.resourcesInvolved ?? [];
  const resource =
    resources.find((entry) => assetIds.has(entry.resourceId)) ?? resources[resources.length - 1];
  return {
    name: resource?.resourceName || resource?.resourceId || '',
    type: resource?.resourceType || '',
  };
}

function summarizeAlerts(
  issues: Issue[],
  assetIds: Set<string>
): { top: DataSecurityAlert[]; bySeverity: Record<Severity, number> } {
  const bySeverity = emptyCounts();
  const alerts: DataSecurityAlert[] = [];
  const seen = new Set<string>();
  for (const issue of issues) {
    if (seen.has(issue.id) || !SEVERITIES.includes(issue.severity as Severity)) continue;
    seen.add(issue.id);
    const severity = issue.severity as Severity;
    bySeverity[severity] += 1;
    const ruleName = issue.metadata?.ruleName;
    const asset = alertAsset(issue, assetIds);
    alerts.push({
      id: issue.id,
      ruleId: issue.ruleId,
      title:
        (typeof ruleName === 'string' && ruleName) ||
        getRuleById(issue.ruleId)?.name ||
        issue.ruleId,
      severity,
      riskScore: Number.isFinite(issue.riskScore) ? Math.min(100, Math.max(0, issue.riskScore)) : 0,
      assetName: asset.name,
      assetType: asset.type,
    });
  }
  alerts.sort((a, b) => b.riskScore - a.riskScore || a.id.localeCompare(b.id));
  return { top: alerts.slice(0, TOP_ALERTS), bySeverity };
}

async function openDataIssues(): Promise<{ issues: Issue[]; unavailable: boolean }> {
  const lists = await Promise.allSettled(
    DATA_RULES.map((ruleId) => issueStore.getOpenIssuesByRule(ruleId))
  );
  const issues = lists.flatMap((list) => (list.status === 'fulfilled' ? list.value : []));
  const failed = lists.filter((list) => list.status === 'rejected').length;
  if (failed) console.warn(`Data security: ${failed} issue lookups failed`);
  return { issues, unavailable: failed > 0 };
}

export async function getDataSecurity(_req: Request, res: Response): Promise<void> {
  try {
    const [inventory, open, scans] = await Promise.all([
      neptuneClient.listDataAssets(MAX_ASSETS),
      openDataIssues(),
      neptuneClient.listDataScanCoverage(MAX_ASSETS),
    ]);
    const engineOf = new Map(scans.items.map((item) => [item.id, scanEngine(item.engine)]));
    const assets = inventory.items.map((record) => ({
      ...toDataAsset(record),
      scannedBy: engineOf.get(record.id) ?? null,
    }));
    const body: DataSecurityResponse = {
      assets,
      dataTypes: summarizeDataTypes(assets),
      alerts: {
        bySeverity: summarizeAlerts(open.issues, new Set(assets.map((asset) => asset.id)))
          .bySeverity,
      },
      coverage: summarizeCoverage(scans.items, scans.truncated),
      truncated: inventory.truncated,
      issuesUnavailable: open.unavailable,
    };
    res.json(body);
  } catch (error) {
    console.error('Error loading data security:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to load data security' });
  }
}

// Only an S3 bucket or Lambda function ARN is ever looked up.
const DATA_ASSET_ARN =
  /^arn:aws(?:-[a-z]+)*:(?:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]|lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]{1,64})$/;
const MAX_READER_ROWS = 20_000;
const MAX_READERS = 500;
// The scanner runs daily; a finding this old was not refreshed by recent scans.
const STALE_AFTER_MS = 3 * 24 * 60 * 60 * 1000;
// Ten locations of at most 1 KB each, with their JSON; anything larger is not the scanner's.
const MAX_LOCATIONS_LENGTH = 16_384;
const CLASSIFICATION_RANK: Record<DataClassification, number> = {
  public: 0,
  internal: 1,
  restricted: 2,
  secret: 3,
};
const S3_OBJECT_READ: ReadAccess = {
  actions: ['s3:GetObject', 's3:GetObjectVersion'],
  service: 's3',
};
const LAMBDA_CONFIG_READ: ReadAccess = {
  actions: ['lambda:GetFunction', 'lambda:GetFunctionConfiguration'],
  service: 'lambda',
};

interface DataAssetDetail {
  asset: DataSecurityAsset;
  dataTypes: DataTypeInfo[];
  stale: boolean;
  // The tag is missing or lower than what the scanner found.
  tagGap: 'untagged' | 'under-classified' | null;
  issues: DataSecurityAlert[];
  issuesUnavailable: boolean;
  readers: { items: SecretReader[]; truncated: boolean; unavailable: boolean } | null;
  // Stored JSON of where the finding matched; the UI validates each entry.
  locations: string | null;
}

function tagGap(asset: DataSecurityAsset): DataAssetDetail['tagGap'] {
  const found = asset.finding?.classification;
  if (!found) return null;
  if (!asset.tagClassification) return 'untagged';
  return CLASSIFICATION_RANK[asset.tagClassification] < CLASSIFICATION_RANK[found]
    ? 'under-classified'
    : null;
}

function isStale(scannedAt: string | null | undefined): boolean {
  const time = scannedAt ? Date.parse(scannedAt) : NaN;
  return Number.isFinite(time) && Date.now() - time > STALE_AFTER_MS;
}

// Identity-policy readers in the asset's own account: who can get the bucket's
// objects, or the function's environment variables. Bucket policies are not
// evaluated, and a grant limited to part of a bucket does not match.
async function readersOf(asset: DataSecurityAsset): Promise<DataAssetDetail['readers']> {
  if (!asset.accountId) return null;
  const isBucket = asset.type === 'S3Bucket';
  try {
    const { rows, truncated } = await neptuneClient.dataReaderRows(
      asset.accountId,
      MAX_READER_ROWS
    );
    const result = secretReaders(
      rows,
      isBucket ? `${asset.id}/*` : asset.id,
      MAX_READERS,
      isBucket ? S3_OBJECT_READ : LAMBDA_CONFIG_READ
    );
    return { items: result.readers, truncated: truncated || result.truncated, unavailable: false };
  } catch (error) {
    console.warn(
      'Data security: reader lookup failed',
      error instanceof Error ? error.name : 'error'
    );
    return { items: [], truncated: false, unavailable: true };
  }
}

export async function getDataAsset(req: Request<{ arn: string }>, res: Response): Promise<void> {
  const { arn } = req.params;
  if (typeof arn !== 'string' || !DATA_ASSET_ARN.test(arn)) {
    res.status(400).json({ code: 'BAD_REQUEST', message: 'Invalid data asset ARN' });
    return;
  }
  try {
    const [record, scannedBy, locations] = await Promise.all([
      neptuneClient.getDataAsset(arn),
      neptuneClient.getDataScanCoverage(arn),
      neptuneClient.getDataLocations(arn),
    ]);
    const asset = record ? { ...toDataAsset(record), scannedBy: scanEngine(scannedBy) } : null;
    if (!asset || (!asset.finding && !asset.tagClassification)) {
      res.status(404).json({ code: 'NOT_FOUND', message: 'Data asset not found' });
      return;
    }
    const [open, readers] = await Promise.all([openDataIssues(), readersOf(asset)]);
    const involved = open.issues.filter((issue) =>
      (issue.resourcesInvolved ?? []).some((resource) => resource.resourceId === arn)
    );
    const body: DataAssetDetail = {
      asset,
      dataTypes: (asset.finding?.dataTypes ?? []).map(typeInfo),
      stale: isStale(asset.finding?.scannedAt),
      tagGap: tagGap(asset),
      issues: summarizeAlerts(involved, new Set([arn])).top,
      issuesUnavailable: open.unavailable,
      readers,
      locations:
        asset.finding && locations && locations.length <= MAX_LOCATIONS_LENGTH ? locations : null,
    };
    res.json(body);
  } catch (error) {
    console.error('Error loading data asset:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to load data asset' });
  }
}
