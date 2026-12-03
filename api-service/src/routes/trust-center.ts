import type { Request, Response } from 'express';
import {
  DynamoDBReconciliationStore,
  DynamoDBReportStore,
  MAPPED_FRAMEWORKS,
  citationsByFramework,
  getControlById,
  PostureTrendStore,
  type ComplianceControlStatus,
  type MappedFramework,
  type PublishedStatus,
  type ReconciliationRecord,
  type ReconciliationStore,
} from '@khalifa/risk-engine';
import { buildForecast } from '../services/trend-forecast';
import { VendorRegisterStore, type VendorRegisterEntry } from '../services/vendor-register-store';
import type { TrendPoint } from '../types';

// The compliance CronJob reconciles every 4 hours. A record older than a day
// means reconciliation has stopped, and statuses that old must not be published.
export const MAX_RECORD_AGE_MS = 24 * 60 * 60 * 1000;

// Published so the trust center can state the staleness window the API
// actually enforces instead of duplicating it in site config.
export const MAX_RECORD_AGE_HOURS = MAX_RECORD_AGE_MS / (60 * 60 * 1000);

export interface PublishableRequirement {
  requirement: string;
  title: string;
  section: string;
  /** EXCEPTION: passes except for findings under an accepted, unexpired exception. */
  status: PublishedStatus;
}

// A mapped-framework requirement derives from canonical controls: it is
// publishable only while every mapped control is itself publishable (CIS, via
// reconciliation agreement and the allowlist) or assessed PASS/FAIL (Khalifa
// baseline, from the latest report). Manual or unevaluated controls keep it
// off the page.
export interface PublishableMappedRequirement extends PublishableRequirement {
  framework: MappedFramework;
}

// Projections publish the direction of the posture, never its contents: a
// fixed metric id (the sync layer owns the public wording), the fitted slope,
// the confidence and the 30-day projection. They are attached by the route
// only while the record is OK — STALE or MISSING publishes nothing, so a
// stale graph cannot project either.
export interface PublishableProjection {
  metric: 'openIssuesBySeverity' | 'openRiskScore' | 'sloBurning';
  perDay: number;
  confidence: 'high' | 'medium' | 'low';
  basisDays: number;
  horizonDays: number;
  projectedValue: number;
  note?: string;
}

// The vendor register feeds the public subprocessor list. Only flagged,
// non-terminated vendors publish, and only the disclosure fields leave Khalifa:
// name, purpose, location, and an https DPA link. Owner, data classes, renewal
// dates, statuses, and ids stay internal.
export interface PublishableSubprocessor {
  name: string;
  purpose: string;
  location: string;
  dpaUrl?: string;
}

export interface PublishableResponse {
  // OK only when the latest record is OK and fresh. Anything else lists nothing.
  status: 'OK' | 'STALE' | 'MISSING';
  generatedAt: string | null;
  requirements: PublishableRequirement[];
  mappedFrameworks: PublishableMappedRequirement[];
  /** Hours after which a record is STALE and nothing is published. */
  maxAgeHours: number;
  /** Only present while status is OK; absent when trends are unreadable. */
  projections?: PublishableProjection[];
  /**
   * Only present while status is OK and the vendor register feed is enabled
   * (VENDOR_REGISTER_TABLE configured). An empty array means "readable and
   * nothing flagged", never "unreadable" — an unreadable register fails the
   * response instead.
   */
  subprocessors?: PublishableSubprocessor[];
  subprocessorsLastUpdated?: string;
}

const PROJECTION_METRICS: PublishableProjection['metric'][] = [
  'openIssuesBySeverity',
  'openRiskScore',
  'sloBurning',
];
const PROJECTION_WINDOW_DAYS = 30;
const PROJECTION_HORIZON_DAYS = 30;

export type BaselineStatuses = ReadonlyMap<string, ComplianceControlStatus>;

// The only fields that leave Khalifa for the public trust center: no accounts,
// regions, counts or disagreements, and only requirements that are both
// publishable (minAgreementDays of agreement with Security Hub) and allowlisted.
export function publishableFrom(
  record: ReconciliationRecord | null,
  now: Date,
  baselineStatuses?: BaselineStatuses
): PublishableResponse {
  if (!record) {
    return {
      status: 'MISSING',
      generatedAt: null,
      requirements: [],
      mappedFrameworks: [],
      maxAgeHours: MAX_RECORD_AGE_HOURS,
    };
  }
  const age = now.getTime() - Date.parse(record.generatedAt);
  if (record.status !== 'OK' || !(age >= 0 && age <= MAX_RECORD_AGE_MS)) {
    return {
      status: 'STALE',
      generatedAt: record.generatedAt,
      requirements: [],
      mappedFrameworks: [],
      maxAgeHours: MAX_RECORD_AGE_HOURS,
    };
  }
  const requirements: PublishableRequirement[] = [];
  const cisPublishable = new Map<string, PublishedStatus>();
  for (const r of record.requirements) {
    if (!r.publishable || !r.allowlisted) continue;
    if (r.securityHubStatus !== 'PASSED' && r.securityHubStatus !== 'FAILED') continue;
    const control = getControlById(r.requirement, 'CIS_AWS_FOUNDATIONS');
    if (!control) continue;
    // Records from before exceptions have no publishedStatus.
    const status: PublishedStatus =
      r.publishedStatus ?? (r.securityHubStatus === 'PASSED' ? 'PASS' : 'FAIL');
    cisPublishable.set(r.requirement, status);
    requirements.push({
      requirement: r.requirement,
      title: control.title,
      section: control.section,
      status,
    });
  }

  const mappedFrameworks = baselineStatuses
    ? deriveMappedPublishable(cisPublishable, baselineStatuses)
    : [];

  return {
    status: 'OK',
    generatedAt: record.generatedAt,
    requirements,
    mappedFrameworks,
    maxAgeHours: MAX_RECORD_AGE_HOURS,
  };
}

/** The worst of the controls' statuses: FAIL, then EXCEPTION, then PASS. */
export function combinedStatus(statuses: readonly PublishedStatus[]): PublishedStatus {
  if (statuses.includes('FAIL')) return 'FAIL';
  if (statuses.includes('EXCEPTION')) return 'EXCEPTION';
  return 'PASS';
}

export function deriveMappedPublishable(
  cisPublishable: ReadonlyMap<string, PublishedStatus>,
  baselineStatuses: BaselineStatuses
): PublishableMappedRequirement[] {
  const published: PublishableMappedRequirement[] = [];
  for (const framework of MAPPED_FRAMEWORKS) {
    for (const citation of citationsByFramework(framework)) {
      const statuses: PublishedStatus[] = [];
      let resolvable = true;
      for (const controlId of citation.controls) {
        const cis = cisPublishable.get(controlId);
        if (cis) {
          statuses.push(cis);
          continue;
        }
        const baseline = baselineStatuses.get(controlId);
        if (baseline === 'PASS' || baseline === 'FAIL') {
          statuses.push(baseline);
          continue;
        }
        resolvable = false;
        break;
      }
      if (!resolvable || statuses.length === 0) continue;
      published.push({
        framework,
        requirement: citation.requirement,
        title: citation.title,
        section: citation.section,
        status: combinedStatus(statuses),
      });
    }
  }
  return published;
}

let store: ReconciliationStore | null = null;
function reconciliationStore(): ReconciliationStore {
  store ??= new DynamoDBReconciliationStore(process.env.REPORTS_TABLE || 'ComplianceReports');
  return store;
}

let reports: DynamoDBReportStore | null = null;
function complianceReportStore(): DynamoDBReportStore {
  reports ??= new DynamoDBReportStore(process.env.REPORTS_TABLE || 'ComplianceReports');
  return reports;
}

export function setReconciliationStoreForTests(s: ReconciliationStore | null): void {
  store = s;
}

export function setReportStoreForTests(s: DynamoDBReportStore | null): void {
  reports = s;
}

let trends: PostureTrendStore | undefined;

function trendStore(): PostureTrendStore {
  trends ??= new PostureTrendStore();
  return trends;
}

export function setTrendStoreForTests(s: PostureTrendStore | null): void {
  trends = s ?? undefined;
}

let vendors: VendorRegisterStore | null = null;
// Tests pin the feed explicitly; undefined means "decide from the environment".
let vendorStoreOverride: VendorRegisterStore | null | undefined;

function vendorFeed(): VendorRegisterStore | null {
  if (vendorStoreOverride !== undefined) return vendorStoreOverride;
  // The feed is enabled exactly when the deployment wires the table; an
  // install without the register keeps its site-config subprocessors.
  const table = process.env.VENDOR_REGISTER_TABLE?.trim();
  if (!table) return null;
  vendors ??= new VendorRegisterStore(table);
  return vendors;
}

export function setVendorStoreForTests(s: VendorRegisterStore | null): void {
  vendorStoreOverride = s;
}

// Deterministic public projection of the register: flagged, non-terminated
// vendors only, name-sorted, four fields, and a "last updated" that is the
// newest register edit among the published rows.
export function publishableSubprocessors(vendors: VendorRegisterEntry[]): {
  subprocessors: PublishableSubprocessor[];
  subprocessorsLastUpdated?: string;
} {
  const published = vendors.filter(
    (vendor) => vendor.subprocessor && vendor.status !== 'terminated'
  );
  const subprocessors = published
    .map((vendor) => ({
      name: vendor.name,
      purpose: vendor.purpose,
      location: vendor.location,
      ...(vendor.dpaUrl ? { dpaUrl: vendor.dpaUrl } : {}),
    }))
    .sort((a, b) => a.name.localeCompare(b.name, 'en'));
  const newest = published
    .map((vendor) => vendor.updatedAt)
    .filter((value) => Number.isFinite(Date.parse(value)))
    .sort()
    .pop();
  return {
    subprocessors,
    ...(newest ? { subprocessorsLastUpdated: newest } : {}),
  };
}

/**
 * Reads the vendor feed for an OK response. Fail closed: an unreadable or
 * truncated register throws (the endpoint answers 500 and the sync keeps the
 * previous deployment live) rather than publishing a short list that would
 * understate who processes data.
 */
async function publishableSubprocessorFeed(): Promise<{
  subprocessors: PublishableSubprocessor[];
  subprocessorsLastUpdated?: string;
} | null> {
  const feed = vendorFeed();
  if (!feed) return null;
  const { items, truncated } = await feed.listVendors();
  if (truncated) {
    throw new Error('Vendor register is truncated; refusing a partial subprocessor list');
  }
  return publishableSubprocessors(items);
}

// One bounded read per metric over the same window the trends page shows,
// through the same forecast (and its staleness honesty) the trends route
// serves. Failure-tolerant: unreadable trends mean no projections, never a
// failed publishable response.
export async function publishableProjections(): Promise<PublishableProjection[] | undefined> {
  try {
    const projections: PublishableProjection[] = [];
    for (const metric of PROJECTION_METRICS) {
      const points = await trendStore().getSeries(metric, PROJECTION_WINDOW_DAYS);
      if (points.length === 0) continue;
      const trendPoints: TrendPoint[] = points.map((point) => ({
        metric: point.metric,
        date: point.date,
        value: point.value,
        accountIds: point.accountIds,
        recordedAt: point.recordedAt,
      }));
      const forecast = buildForecast(metric, trendPoints);
      if (!forecast) continue;
      const target = forecast.projected.find((p) => p.days === PROJECTION_HORIZON_DAYS);
      if (!target) continue;
      projections.push({
        metric,
        perDay: Math.round(forecast.slopePerDay * 100) / 100,
        confidence: forecast.confidence,
        basisDays: forecast.basisDays,
        horizonDays: PROJECTION_HORIZON_DAYS,
        projectedValue: Math.round(target.value * 10) / 10,
        ...(forecast.note ? { note: forecast.note } : {}),
      });
    }
    return projections.length > 0 ? projections : undefined;
  } catch (error) {
    console.error('Error reading trend forecasts for projections:', error);
    return undefined;
  }
}

export async function getPublishableRequirements(_req: Request, res: Response): Promise<void> {
  try {
    const record = await reconciliationStore().getLatest();

    // The baseline report backs the mapped frameworks. An unreadable report
    // leaves them unpublished rather than failing the CIS response.
    let baselineStatuses: BaselineStatuses | undefined;
    try {
      const report = await complianceReportStore().getLatestReport('KHALIFA_BASELINE');
      baselineStatuses = new Map(
        (report?.controls ?? []).map(
          (result) => [result.control.id, result.status] as [string, ComplianceControlStatus]
        )
      );
    } catch (error) {
      console.error('Error reading the Khalifa baseline report:', error);
      baselineStatuses = undefined;
    }

    const response = publishableFrom(record, new Date(), baselineStatuses);
    // Projections ride the same gate: nothing publishes while the record is
    // not OK, and a projection failure never fails the response.
    if (response.status === 'OK') {
      const projections = await publishableProjections();
      if (projections) response.projections = projections;
      const subprocessors = await publishableSubprocessorFeed();
      if (subprocessors) {
        response.subprocessors = subprocessors.subprocessors;
        if (subprocessors.subprocessorsLastUpdated) {
          response.subprocessorsLastUpdated = subprocessors.subprocessorsLastUpdated;
        }
      }
    }
    res.json(response);
  } catch (error) {
    console.error('Error reading the publishable posture sources:', error);
    res.status(500).json({
      code: 'INTERNAL_ERROR',
      message: 'Failed to read the publishable posture sources',
    });
  }
}
