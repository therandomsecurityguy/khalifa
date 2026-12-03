import type { Request, Response } from 'express';
import {
  DynamoDBReconciliationStore,
  DynamoDBReportStore,
  citationsByFramework,
  getControlById,
  type ComplianceControlStatus,
  type ExceptionStatus,
  type FailingAccount,
  type MappedFramework,
  type PublishedStatus,
  type ReconciliationRecord,
  type ReconciliationStore,
  type Regression,
  type RequirementReconciliation,
} from '@khalifa/risk-engine';
import { MAX_RECORD_AGE_MS, combinedStatus, type BaselineStatuses } from './trust-center';

/**
 * The trust-center side of the compliance pages: for every CIS requirement,
 * Security Hub's status beside Khalifa's and whether it is published; for
 * every SOC 2 and ISO 27001 requirement, the same for each control it cites.
 * Internal only: unlike the publishable endpoint it carries accounts, Regions,
 * exceptions and regressions, so it is for staff (requireViewer), never the sync.
 */

export const TRUST_CENTER_MAPPED_FRAMEWORKS: MappedFramework[] = ['SOC2', 'ISO27001'];

/**
 * PASS / FAIL / EXCEPTION: published with that status. NOT_PUBLISHABLE: a CIS
 * control the reconciliation holds back (see blockedBy). NO_RESULT: no CIS
 * reconciliation entry, or no baseline result. MANUAL / NOT_EVALUATED /
 * NOT_APPLICABLE: the baseline control's own status.
 */
export type TrustCenterState =
  PublishedStatus | 'NOT_PUBLISHABLE' | 'NO_RESULT' | 'MANUAL' | 'NOT_EVALUATED' | 'NOT_APPLICABLE';

export interface TrustCenterControl {
  id: string;
  source: 'CIS' | 'BASELINE';
  title: string;
  state: TrustCenterState;
  /** CIS only: what Security Hub shows now, published or not. */
  currentStatus?: PublishedStatus | null;
  /** CIS only: Khalifa's own status, and the account/regions where the two disagree. */
  khalifaStatus?: string | null;
  disagreements?: number;
  blockedBy?: RequirementReconciliation['blockedBy'];
  stableDays?: number;
  failing?: FailingAccount[];
  exceptionIds?: string[];
}

export interface TrustCenterRequirement {
  framework: MappedFramework;
  requirement: string;
  title: string;
  section: string;
  /** BLOCKED: some cited control is not publishable or has no result yet. */
  status: PublishedStatus | 'BLOCKED';
  controls: TrustCenterControl[];
}

export interface TrustCenterStatusResponse {
  /** The record's own state; OK records older than a day read STALE. */
  status: 'OK' | 'STALE' | 'MISSING';
  generatedAt: string | null;
  baselineAvailable: boolean;
  /** Every CIS requirement the reconciliation covers. */
  cis: TrustCenterControl[];
  /** Every SOC 2 and ISO 27001 requirement. */
  requirements: TrustCenterRequirement[];
  exceptions: ExceptionStatus[];
  regressionBaseline: string | null;
  regressionCount: number;
  regressions: Regression[];
  newlyFailing: string[];
}

const PUBLISHED: ReadonlySet<TrustCenterState> = new Set(['PASS', 'FAIL', 'EXCEPTION']);

function cisControl(id: string, r: RequirementReconciliation | undefined): TrustCenterControl {
  const title = getControlById(id, 'CIS_AWS_FOUNDATIONS')?.title ?? id;
  if (!r) return { id, source: 'CIS', title, state: 'NO_RESULT' };
  const currentStatus =
    r.publishedStatus ??
    (r.securityHubStatus === 'PASSED' ? 'PASS' : r.securityHubStatus === 'FAILED' ? 'FAIL' : null);
  return {
    id,
    source: 'CIS',
    title,
    state: r.publishable && r.allowlisted && currentStatus ? currentStatus : 'NOT_PUBLISHABLE',
    currentStatus,
    khalifaStatus: r.khalifaStatus,
    disagreements: r.counts?.DISAGREE ?? 0,
    blockedBy: r.blockedBy,
    stableDays: r.stableDays,
    failing: r.failing ?? [],
    exceptionIds: r.exceptionIds ?? [],
  };
}

function baselineControl(
  id: string,
  status: ComplianceControlStatus | undefined
): TrustCenterControl {
  const title = getControlById(id, 'KHALIFA_BASELINE')?.title ?? id;
  const state: TrustCenterState =
    status === 'PASS' || status === 'FAIL'
      ? status
      : status === 'MANUAL' || status === 'NOT_EVALUATED' || status === 'NOT_APPLICABLE'
        ? status
        : 'NO_RESULT';
  return { id, source: 'BASELINE', title, state };
}

/**
 * Mirrors deriveMappedPublishable: a requirement publishes only when every
 * cited control is published, and takes the worst status; otherwise BLOCKED.
 */
export function trustCenterStatusFrom(
  record: ReconciliationRecord | null,
  baselineStatuses: BaselineStatuses | undefined,
  now: Date
): TrustCenterStatusResponse {
  const fresh =
    record?.status === 'OK' &&
    now.getTime() - Date.parse(record.generatedAt) >= 0 &&
    now.getTime() - Date.parse(record.generatedAt) <= MAX_RECORD_AGE_MS;
  const usable = fresh ? record : null;
  const cis = new Map((usable?.requirements ?? []).map((r) => [r.requirement, r]));
  const requirements: TrustCenterRequirement[] = [];
  for (const framework of TRUST_CENTER_MAPPED_FRAMEWORKS) {
    for (const citation of citationsByFramework(framework)) {
      const controls = citation.controls.map((id) =>
        getControlById(id, 'CIS_AWS_FOUNDATIONS')
          ? cisControl(id, cis.get(id))
          : baselineControl(id, baselineStatuses?.get(id))
      );
      const published = controls.every((c) => PUBLISHED.has(c.state));
      requirements.push({
        framework,
        requirement: citation.requirement,
        title: citation.title,
        section: citation.section,
        status:
          published && controls.length > 0
            ? combinedStatus(controls.map((c) => c.state as PublishedStatus))
            : 'BLOCKED',
        controls,
      });
    }
  }
  return {
    status: !record ? 'MISSING' : fresh ? 'OK' : 'STALE',
    generatedAt: record?.generatedAt ?? null,
    baselineAvailable: baselineStatuses !== undefined,
    cis: [...cis.entries()]
      .filter(([id]) => getControlById(id, 'CIS_AWS_FOUNDATIONS'))
      .map(([id, r]) => cisControl(id, r)),
    requirements,
    exceptions: usable?.exceptions ?? [],
    regressionBaseline: usable?.regressionBaseline ?? null,
    regressionCount: usable?.regressionCount ?? 0,
    regressions: usable?.regressions ?? [],
    newlyFailing: usable?.newlyFailing ?? [],
  };
}

let store: ReconciliationStore | null = null;
let reports: DynamoDBReportStore | null = null;

export function setTrustCenterStatusStoresForTests(
  s: ReconciliationStore | null,
  r: DynamoDBReportStore | null
): void {
  store = s;
  reports = r;
}

export async function getTrustCenterStatus(_req: Request, res: Response): Promise<void> {
  try {
    store ??= new DynamoDBReconciliationStore(process.env.REPORTS_TABLE || 'ComplianceReports');
    reports ??= new DynamoDBReportStore(process.env.REPORTS_TABLE || 'ComplianceReports');
    const record = await store.getLatest();
    let baselineStatuses: BaselineStatuses | undefined;
    try {
      const report = await reports.getLatestReport('KHALIFA_BASELINE');
      baselineStatuses = new Map(
        (report?.controls ?? []).map(
          (result) => [result.control.id, result.status] as [string, ComplianceControlStatus]
        )
      );
    } catch (error) {
      console.error('Error reading the Khalifa baseline report:', error);
    }
    res.json(trustCenterStatusFrom(record, baselineStatuses, new Date()));
  } catch (error) {
    console.error('Error reading the CIS reconciliation record:', error);
    res.status(500).json({
      code: 'INTERNAL_ERROR',
      message: 'Failed to read the reconciliation record',
    });
  }
}
