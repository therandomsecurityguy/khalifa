import type { AnomalyRecord } from './anomalies';
import {
  SECRET_READ_BASELINE_MARGIN_DAYS,
  SECRET_READ_NEW_IP_WINDOW_DAYS,
  partitionRange,
  partitionWindow,
} from './anomalies';
import { ACCESS_DENIED_SPIKE_THRESHOLD } from './baseline';

/**
 * Per-principal behavioral baselines (UEBA v1).
 *
 * The analyzer aggregates each principal's own history — source IPs, services,
 * hour-of-day activity, active days and daily AccessDenied counts — over the
 * baseline window (the analysis window minus the recent week), stores it, and
 * then measures the recent week against it. A deviation is only ever relative
 * to the principal: a quiet human's first novel IP is one, and the same IP for
 * a principal that uses it daily is not. The stored profile scores the secret
 * reads (novel IPs, off-hours, new services) and the denied-spike weekly view
 * (recent volume against the principal's own rate); the per-day AccessDenied
 * detector keeps its own day-granular comparison. Fixed thresholds remain only
 * as the cold-start path for principals with too little history to baseline.
 */

// The recent-week window the deviations are measured over; the same 7-day
// span the fixed secret-read rule used.
export const RECENT_WINDOW_DAYS = SECRET_READ_NEW_IP_WINDOW_DAYS;
// Below this many active days the principal has too little history to
// baseline; the fixed thresholds apply instead.
export const BASELINE_COLD_START_DAYS = 30;
// Item-size bounds: a principal's IP list or service list cannot grow the
// baseline item without limit.
export const BASELINE_IP_CAP = 100;
export const BASELINE_SERVICE_CAP = 50;

// The old fixed margins, retained for the cold-start path only.
export const COLD_START_MARGIN_DAYS = SECRET_READ_BASELINE_MARGIN_DAYS;

const EXCLUDED_EVENT_SOURCES = `'elasticloadbalancing.amazonaws.com', 'monitoring.amazonaws.com', 'logs.amazonaws.com'`;
const SECRET_READ_EVENT_NAMES = `'GetSecretValue', 'BatchGetSecretValue'`;
const SECRETS_MANAGER_SOURCE = 'secretsmanager.amazonaws.com';

export interface SqlQuery {
  id: string;
  sql: string;
}

export interface BaselineWindow {
  from: string;
  to: string;
  updatedAt: string;
  ttl: number;
}

export interface SourceIpHistoryEntry {
  ip: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface ServiceHistoryEntry {
  source: string;
  count: number;
  firstSeen: string;
}

export interface PrincipalBaseline {
  principalArn: string;
  firstSeen: string;
  activeDays: number;
  events: number;
  deniedTotal: number;
  deniedMeanPerDay: number;
  deniedStdPerDay: number;
  ips: SourceIpHistoryEntry[];
  services: ServiceHistoryEntry[];
  hours: number[];
  baselineFrom: string;
  baselineTo: string;
  updatedAt: string;
  ttl: number;
}

export interface RecentSecretReadRow {
  principalArn: string;
  sourceIp: string;
  eventCount: number;
  firstSeen: string;
  lastSeen: string;
}

export interface RecentDeniedRow {
  principalArn: string;
  sourceIp: string;
  eventCount: number;
  firstSeen: string;
  lastSeen: string;
}

interface BaselineActivityDayRow {
  principalArn: string;
  day: string;
  firstSeen: string;
  eventCount: number;
  deniedCount: number;
}

interface BaselineIpRow {
  principalArn: string;
  ip: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

interface BaselineServiceRow {
  principalArn: string;
  eventSource: string;
  count: number;
  firstSeen: string;
}

interface BaselineHourRow {
  principalArn: string;
  hour: number;
  count: number;
}

// --- Queries ---------------------------------------------------------------

// The baseline window ends where the recent window begins, so the two never
// read the same day and a deviation cannot be measured against itself.
export function baselineWindowBounds(days: number, now: Date): { from: string; to: string } {
  const to = new Date(now.getTime() - RECENT_WINDOW_DAYS * 86_400_000);
  const from = new Date(now.getTime() - days * 86_400_000);
  return { from: from.toISOString(), to: to.toISOString() };
}

export function buildBaselineQueries(database: string, days: number): SqlQuery[] {
  const range = partitionRange(days, RECENT_WINDOW_DAYS);
  const timeRange =
    `from_iso8601_timestamp(eventtime) >= current_timestamp - interval '${days}' day` +
    ` AND from_iso8601_timestamp(eventtime) < current_timestamp - interval '${RECENT_WINDOW_DAYS}' day`;
  const principalFilter = `useridentity.arn IS NOT NULL AND useridentity.arn != ''`;

  return [
    {
      id: 'BASELINE_ACTIVITY',
      sql: `
    SELECT
      useridentity.arn AS principal_arn,
      date_format(from_iso8601_timestamp(eventtime), '%Y-%m-%d') AS day,
      MIN(from_iso8601_timestamp(eventtime)) AS first_seen,
      COUNT(*) AS event_count,
      SUM(CASE WHEN errorcode = 'AccessDenied' THEN 1 ELSE 0 END) AS denied_count
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND ${principalFilter}
      AND eventsource NOT IN (${EXCLUDED_EVENT_SOURCES})
    GROUP BY useridentity.arn, date_format(from_iso8601_timestamp(eventtime), '%Y-%m-%d')
  `,
    },
    {
      id: 'BASELINE_IPS',
      sql: `
    SELECT
      useridentity.arn AS principal_arn,
      sourceipaddress AS source_ip,
      COUNT(*) AS event_count,
      from_iso8601_timestamp(MIN(eventtime)) AS first_seen,
      from_iso8601_timestamp(MAX(eventtime)) AS last_seen
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND ${principalFilter}
      AND sourceipaddress IS NOT NULL
      AND eventsource NOT IN (${EXCLUDED_EVENT_SOURCES})
    GROUP BY useridentity.arn, sourceipaddress
  `,
    },
    {
      id: 'BASELINE_SERVICES',
      sql: `
    SELECT
      useridentity.arn AS principal_arn,
      eventsource,
      COUNT(*) AS event_count,
      from_iso8601_timestamp(MIN(eventtime)) AS first_seen
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND ${principalFilter}
      AND eventsource NOT IN (${EXCLUDED_EVENT_SOURCES})
    GROUP BY useridentity.arn, eventsource
  `,
    },
    {
      id: 'BASELINE_HOURS',
      sql: `
    SELECT
      useridentity.arn AS principal_arn,
      hour(from_iso8601_timestamp(eventtime)) AS hour_of_day,
      COUNT(*) AS event_count
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND ${principalFilter}
      AND eventsource NOT IN (${EXCLUDED_EVENT_SOURCES})
    GROUP BY useridentity.arn, hour(from_iso8601_timestamp(eventtime))
  `,
    },
  ];
}

// The recent window in full: no novelty join and no having-count filter. The
// deviations are measured in code against the stored baselines, not in SQL
// against fixed windows.
export function buildRecentReadsQuery(database: string): SqlQuery {
  const range = partitionWindow(RECENT_WINDOW_DAYS);
  const timeRange = `from_iso8601_timestamp(eventtime) >= current_timestamp - interval '${RECENT_WINDOW_DAYS}' day`;
  const principalFilter = `useridentity.arn IS NOT NULL AND useridentity.arn != ''`;
  return {
    id: 'RECENT_SECRET_READS',
    sql: `
    SELECT
      useridentity.arn AS principal_arn,
      sourceipaddress AS source_ip,
      COUNT(*) AS event_count,
      from_iso8601_timestamp(MIN(eventtime)) AS first_seen,
      from_iso8601_timestamp(MAX(eventtime)) AS last_seen
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND eventname IN (${SECRET_READ_EVENT_NAMES})
      AND ${principalFilter}
      AND sourceipaddress IS NOT NULL
    GROUP BY useridentity.arn, sourceipaddress
  `,
  };
}

// The recent week's AccessDenied totals per principal and IP: the weekly view
// kmain's model measures against the principal's stored rate. The per-day
// detector keeps its own daily-count query.
export function buildRecentDeniedQuery(database: string): SqlQuery {
  const range = partitionWindow(RECENT_WINDOW_DAYS);
  const timeRange = `from_iso8601_timestamp(eventtime) >= current_timestamp - interval '${RECENT_WINDOW_DAYS}' day`;
  const principalFilter = `useridentity.arn IS NOT NULL AND useridentity.arn != ''`;
  return {
    id: 'RECENT_DENIED',
    sql: `
    SELECT
      useridentity.arn AS principal_arn,
      sourceipaddress AS source_ip,
      COUNT(*) AS event_count,
      from_iso8601_timestamp(MIN(eventtime)) AS first_seen,
      from_iso8601_timestamp(MAX(eventtime)) AS last_seen
    FROM ${database}.cloudtrail_logs
    WHERE ${range} AND ${timeRange}
      AND errorcode = 'AccessDenied'
      AND ${principalFilter}
      AND sourceipaddress IS NOT NULL
      AND eventsource NOT IN (${EXCLUDED_EVENT_SOURCES})
    GROUP BY useridentity.arn, sourceipaddress
  `,
  };
}

// --- Row parsing -----------------------------------------------------------

type AthenaCell = { VarCharValue?: string } | undefined;

function required(value: string | undefined, name: string, rowNumber: number): string {
  const normalized = value?.trim();
  if (!normalized) {
    throw new Error(`Invalid Athena row ${rowNumber}: ${name} is required`);
  }
  return normalized;
}

function integer(value: string | undefined, name: string, rowNumber: number): number {
  const raw = required(value, name, rowNumber);
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid Athena row ${rowNumber}: ${name} must be an integer`);
  }
  return Number(raw);
}

function timestamp(value: string | undefined, name: string, rowNumber: number): string {
  const raw = required(value, name, rowNumber);
  if (Number.isNaN(Date.parse(raw))) {
    throw new Error(`Invalid Athena row ${rowNumber}: ${name} must be a timestamp`);
  }
  return raw;
}

function columns(data: AthenaCell[], expected: number, rowNumber: number): void {
  if (!data || data.length !== expected) {
    throw new Error(`Invalid Athena row ${rowNumber}: expected ${expected} columns`);
  }
}

export function parseBaselineActivityRow(
  data: AthenaCell[],
  rowNumber: number
): BaselineActivityDayRow {
  columns(data, 5, rowNumber);
  return {
    principalArn: required(data[0]?.VarCharValue, 'principal_arn', rowNumber),
    day: required(data[1]?.VarCharValue, 'day', rowNumber),
    firstSeen: timestamp(data[2]?.VarCharValue, 'first_seen', rowNumber),
    eventCount: integer(data[3]?.VarCharValue, 'event_count', rowNumber),
    deniedCount: integer(data[4]?.VarCharValue, 'denied_count', rowNumber),
  };
}

export function parseBaselineIpRow(data: AthenaCell[], rowNumber: number): BaselineIpRow {
  columns(data, 5, rowNumber);
  return {
    principalArn: required(data[0]?.VarCharValue, 'principal_arn', rowNumber),
    ip: required(data[1]?.VarCharValue, 'source_ip', rowNumber),
    count: integer(data[2]?.VarCharValue, 'event_count', rowNumber),
    firstSeen: timestamp(data[3]?.VarCharValue, 'first_seen', rowNumber),
    lastSeen: timestamp(data[4]?.VarCharValue, 'last_seen', rowNumber),
  };
}

export function parseBaselineServiceRow(data: AthenaCell[], rowNumber: number): BaselineServiceRow {
  columns(data, 4, rowNumber);
  return {
    principalArn: required(data[0]?.VarCharValue, 'principal_arn', rowNumber),
    eventSource: required(data[1]?.VarCharValue, 'eventsource', rowNumber),
    count: integer(data[2]?.VarCharValue, 'event_count', rowNumber),
    firstSeen: timestamp(data[3]?.VarCharValue, 'first_seen', rowNumber),
  };
}

export function parseBaselineHourRow(data: AthenaCell[], rowNumber: number): BaselineHourRow {
  columns(data, 3, rowNumber);
  const hour = integer(data[1]?.VarCharValue, 'hour_of_day', rowNumber);
  if (hour > 23) {
    throw new Error(`Invalid Athena row ${rowNumber}: hour_of_day must be 0-23`);
  }
  return {
    principalArn: required(data[0]?.VarCharValue, 'principal_arn', rowNumber),
    hour,
    count: integer(data[2]?.VarCharValue, 'event_count', rowNumber),
  };
}

export function parseRecentSecretReadRow(
  data: AthenaCell[],
  rowNumber: number
): RecentSecretReadRow {
  columns(data, 5, rowNumber);
  return {
    principalArn: required(data[0]?.VarCharValue, 'principal_arn', rowNumber),
    sourceIp: required(data[1]?.VarCharValue, 'source_ip', rowNumber),
    eventCount: integer(data[2]?.VarCharValue, 'event_count', rowNumber),
    firstSeen: timestamp(data[3]?.VarCharValue, 'first_seen', rowNumber),
    lastSeen: timestamp(data[4]?.VarCharValue, 'last_seen', rowNumber),
  };
}

export function parseRecentDeniedRow(data: AthenaCell[], rowNumber: number): RecentDeniedRow {
  return parseRecentSecretReadRow(data, rowNumber);
}

// --- Baseline building -----------------------------------------------------

export function buildBaselineItems(
  input: {
    activity: BaselineActivityDayRow[];
    ips: BaselineIpRow[];
    services: BaselineServiceRow[];
    hours: BaselineHourRow[];
  },
  window: BaselineWindow
): PrincipalBaseline[] {
  const byPrincipal = new Map<string, PrincipalBaseline>();
  const ensure = (arn: string): PrincipalBaseline => {
    let item = byPrincipal.get(arn);
    if (!item) {
      item = {
        principalArn: arn,
        firstSeen: window.to,
        activeDays: 0,
        events: 0,
        deniedTotal: 0,
        deniedMeanPerDay: 0,
        deniedStdPerDay: 0,
        ips: [],
        services: [],
        hours: new Array(24).fill(0),
        baselineFrom: window.from,
        baselineTo: window.to,
        updatedAt: window.updatedAt,
        ttl: window.ttl,
      };
      byPrincipal.set(arn, item);
    }
    return item;
  };

  const deniedDays = new Map<string, { principalArn: string; counts: Map<string, number> }>();
  for (const row of input.activity) {
    const item = ensure(row.principalArn);
    item.activeDays += 1;
    item.events += row.eventCount;
    item.deniedTotal += row.deniedCount;
    if (row.firstSeen < item.firstSeen) item.firstSeen = row.firstSeen;
    const daily = deniedDays.get(row.principalArn) ?? {
      principalArn: row.principalArn,
      counts: new Map<string, number>(),
    };
    daily.counts.set(row.day, row.deniedCount);
    deniedDays.set(row.principalArn, daily);
  }
  for (const row of input.ips) {
    const item = ensure(row.principalArn);
    item.ips.push({
      ip: row.ip,
      count: row.count,
      firstSeen: row.firstSeen,
      lastSeen: row.lastSeen,
    });
  }
  for (const row of input.services) {
    const item = ensure(row.principalArn);
    item.services.push({ source: row.eventSource, count: row.count, firstSeen: row.firstSeen });
  }
  for (const row of input.hours) {
    ensure(row.principalArn).hours[row.hour] += row.count;
  }

  for (const item of byPrincipal.values()) {
    item.ips = item.ips.sort((a, b) => b.count - a.count).slice(0, BASELINE_IP_CAP);
    item.services = item.services.sort((a, b) => b.count - a.count).slice(0, BASELINE_SERVICE_CAP);
    // Mean and standard deviation of the principal's daily denied volume: the
    // rate a spike must meaningfully exceed. Window days without activity
    // count as zero-denial days, so a principal that bursts once in a while
    // has the spread to prove it.
    const windowDays = Math.max(
      1,
      Math.round((Date.parse(window.to) - Date.parse(window.from)) / 86_400_000)
    );
    const daily = deniedDays.get(item.principalArn)?.counts ?? new Map<string, number>();
    const mean = item.deniedTotal / windowDays;
    let sumSquares = 0;
    for (const count of daily.values()) sumSquares += (count - mean) ** 2;
    sumSquares += (windowDays - daily.size) * mean * mean;
    const std = Math.sqrt(sumSquares / windowDays);
    item.deniedMeanPerDay = round2(mean);
    item.deniedStdPerDay = round2(std);
  }

  return [...byPrincipal.values()];
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

// --- Deviation detection ---------------------------------------------------

// Athena renders timestamps as `2026-09-10 03:14:15.000 UTC`, not ISO 8601.
function hourOf(timestamp: string): number {
  return new Date(timestamp).getUTCHours();
}

function baselineEstablished(baseline: PrincipalBaseline | undefined): boolean {
  return !!baseline && baseline.activeDays >= BASELINE_COLD_START_DAYS;
}

/**
 * Secrets read from a source IP outside the principal's own history. Score
 * anchors: 0.5 for the novel IP itself, +0.25 when the activity falls in an
 * hour with no baseline activity, +0.25 when the service was never used
 * during the baseline window; capped at 1. Cold start (too little history)
 * falls back to the fixed window: first-seen IP plus a 30-day-old principal.
 */
export function secretReadAnomalies(
  reads: RecentSecretReadRow[],
  baselines: Map<string, PrincipalBaseline>
): AnomalyRecord[] {
  const anomalies: AnomalyRecord[] = [];
  for (const read of reads) {
    const baseline = baselines.get(read.principalArn);
    if (baseline?.ips.some((entry) => entry.ip === read.sourceIp)) continue;
    if (baselineEstablished(baseline) && baseline) {
      const offHours = baseline.hours[hourOf(read.firstSeen)] === 0;
      const newService = !baseline.services.some(
        (entry) => entry.source === SECRETS_MANAGER_SOURCE
      );
      const deviationScore = Math.min(1, 0.5 + (offHours ? 0.25 : 0) + (newService ? 0.25 : 0));
      anomalies.push({
        type: 'SECRET_READ_NEW_SOURCE_IP',
        principalArn: read.principalArn,
        sourceIp: read.sourceIp,
        eventCount: read.eventCount,
        firstSeen: read.firstSeen,
        lastSeen: read.lastSeen,
        deviationScore: round2(deviationScore),
        deviationMethod: 'baseline',
        baselineSampleDays: baseline.activeDays,
        ...(offHours ? { offHours: true } : {}),
        ...(newService ? { newService: true } : {}),
      });
      continue;
    }

    // Cold start: the fixed rule. A principal with any baseline history must
    // predate the read by the old 30-day margin; without a baseline there is
    // not enough history to claim novelty at all.
    if (
      baseline &&
      Date.parse(baseline.firstSeen) <=
        Date.parse(read.firstSeen) - COLD_START_MARGIN_DAYS * 86_400_000
    ) {
      anomalies.push({
        type: 'SECRET_READ_NEW_SOURCE_IP',
        principalArn: read.principalArn,
        sourceIp: read.sourceIp,
        eventCount: read.eventCount,
        firstSeen: read.firstSeen,
        lastSeen: read.lastSeen,
        deviationScore: 0.5,
        deviationMethod: 'threshold',
        baselineSampleDays: baseline.activeDays,
      });
    }
  }
  return anomalies;
}

/**
 * AccessDenied volume above the principal's own rate. Expected volume over
 * the recent window is max(floor, window x (mean + std)) of the principal's
 * daily denials, so noisy CI principals are not flagged by their normal
 * volume; the fixed floor applies alone during cold start. Score anchors:
 * 0.5 + ratio/8 capped at 1 for the baseline method (ratio = recent /
 * expected), recent / (2 x floor) for the threshold method. The per-day
 * detector runs first; callers skip the pairs it already flagged.
 */
export function deniedAnomalies(
  denied: RecentDeniedRow[],
  baselines: Map<string, PrincipalBaseline>
): AnomalyRecord[] {
  const anomalies: AnomalyRecord[] = [];
  for (const row of denied) {
    const baseline = baselines.get(row.principalArn);
    const established = baselineEstablished(baseline) && !!baseline;
    // Stored items written before the denied statistics existed read as zero.
    const mean = baseline?.deniedMeanPerDay ?? 0;
    const std = baseline?.deniedStdPerDay ?? 0;
    const expected = established
      ? Math.max(ACCESS_DENIED_SPIKE_THRESHOLD, RECENT_WINDOW_DAYS * (mean + std))
      : ACCESS_DENIED_SPIKE_THRESHOLD;
    if (row.eventCount < expected) continue;

    const ratio = row.eventCount / expected;
    const deviationScore = established
      ? Math.min(1, 0.5 + ratio / 8)
      : Math.min(1, row.eventCount / (2 * ACCESS_DENIED_SPIKE_THRESHOLD));

    anomalies.push({
      type: 'ACCESS_DENIED_SPIKE',
      principalArn: row.principalArn,
      sourceIp: row.sourceIp,
      eventCount: row.eventCount,
      firstSeen: row.firstSeen,
      lastSeen: row.lastSeen,
      deviationScore: round2(deviationScore),
      deviationMethod: established ? 'baseline' : 'threshold',
      baselineSampleDays: baseline?.activeDays ?? 0,
      baselineExpected: Math.round(expected),
    });
  }
  return anomalies;
}
