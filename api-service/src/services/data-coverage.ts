import type { DataScanCoverageRecord } from './neptune-client';
import type {
  DataScanCoverage,
  DataScanCoverageGroup,
  DataScanEngine,
  DataScanErrorType,
} from '../types';

const SCAN_ENGINES = new Set<string>(['macie', 'regex', 'none', 'failed']);
const ERROR_TYPES = new Set<string>([
  'throttled',
  'access-denied',
  'not-found',
  'invalid-request',
  'other',
]);
const MAX_LISTED = 500;

export function scanEngine(value: string | null): DataScanEngine | null {
  return value && SCAN_ENGINES.has(value) ? (value as DataScanEngine) : null;
}

function group(): DataScanCoverageGroup {
  return { count: 0, items: [] };
}

export function summarizeCoverage(
  items: DataScanCoverageRecord[],
  truncated: boolean
): DataScanCoverage {
  const counts: Record<DataScanEngine, number> = { macie: 0, regex: 0, none: 0, failed: 0 };
  const coverage: DataScanCoverage = {
    total: 0,
    counts,
    checkedAt: null,
    macie: { scanned: group(), failed: group() },
    regex: { scanned: group(), failed: group(), functions: group() },
    notScanned: group(),
    truncated,
  };
  const add = (target: DataScanCoverageGroup, item: DataScanCoverageRecord) => {
    target.count += 1;
    if (target.items.length >= MAX_LISTED) {
      coverage.truncated = true;
      return;
    }
    const errorType = ERROR_TYPES.has(item.errorType)
      ? (item.errorType as DataScanErrorType)
      : undefined;
    target.items.push({
      id: item.id,
      name: item.name,
      accountId: item.accountId,
      ...(errorType && { errorType }),
    });
  };

  for (const item of items) {
    const engine = scanEngine(item.engine);
    if (!engine) continue;
    // Functions are checked by the collector on its own schedule; the last
    // scan is the bucket scan's.
    if (item.type === 'LambdaFunction') {
      if (engine === 'regex') add(coverage.regex.functions, item);
      if (engine === 'failed') add(coverage.regex.failed, item);
      continue;
    }
    if (item.checkedAt && (!coverage.checkedAt || item.checkedAt > coverage.checkedAt)) {
      coverage.checkedAt = item.checkedAt;
    }
    counts[engine] += 1;
    if (engine === 'macie') add(coverage.macie.scanned, item);
    if (engine === 'regex') add(coverage.regex.scanned, item);
    if (engine === 'none') add(coverage.notScanned, item);
    // Records from before the failing engine was saved have no column.
    if (engine === 'failed' && item.failedEngine === 'macie') add(coverage.macie.failed, item);
    if (engine === 'failed' && item.failedEngine === 'regex') add(coverage.regex.failed, item);
  }
  coverage.total = counts.macie + counts.regex + counts.none + counts.failed;
  return coverage;
}
