import { MAX_ANOMALY_DETAIL, type AnomalyRecord } from './anomalies';

// Bedrock model invocation logs are an optional analyzer input: operator-
// enabled in Bedrock, delivered to S3 as gzipped JSON Lines under
// AWSLogs/<account>/BedrockModelInvocationLogs/<region>/<yyyy/MM/dd/HH>/, and
// catalogued by the deploy module's Glue table when
// model_invocation_logs_s3_uri is set. Unlike CloudTrail management events,
// these record the actual bedrock-runtime calls (InvokeModel/Converse and
// their streaming forms) with the caller's identity, model and token counts,
// so per-principal volume baselines come from data-plane truth. When the
// input is off, nothing here runs and every surface built on it must say so.

export const INVOCATION_EVAL_DAYS = 7;
export const INVOCATION_BASELINE_DAYS = 30;
export const INVOCATION_MIN_BASELINE_DAYS = 7;
export const INVOCATION_DEVIATIONS = 3;
// Volume floors keep a handful of calls from flagging: the decision is about
// meaningful change, not any change.
export const INVOCATION_MIN_COUNT = 50;
// A perfectly steady baseline has zero spread; the floor on the standard
// deviation keeps a constant principal from flagging on every extra call.
export const INVOCATION_STDDEV_FLOOR_RATIO = 0.1;
// Cold start, before enough baseline days exist: a fixed floor only.
export const INVOCATION_COLD_START_THRESHOLD = 100;

const DAY_MS = 86_400_000;
const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

export interface DailyInvocationCount {
  principalArn: string;
  /** yyyy-MM-dd, UTC. */
  day: string;
  count: number;
  models: string[];
  firstSeen: string;
  lastSeen: string;
}

// Per-principal-per-day invocation counts across the evaluation window and the
// baseline before it. The partition predicate keeps Athena on the projected
// datehour partitions; it is not a substitute for the timestamp filter.
export function buildInvocationVolumeQuery(database: string, table: string): string {
  const totalDays = INVOCATION_EVAL_DAYS + INVOCATION_BASELINE_DAYS;
  return `
    SELECT
      identity.arn AS principal_arn,
      date_format(from_iso8601_timestamp(\`timestamp\`), '%Y-%m-%d') AS day,
      COUNT(*) AS invocation_count,
      array_join(array_agg(DISTINCT modelid), ', ') AS models,
      from_iso8601_timestamp(MIN(\`timestamp\`)) AS first_seen,
      from_iso8601_timestamp(MAX(\`timestamp\`)) AS last_seen
    FROM ${database}.${table}
    WHERE datehour >= date_format(current_timestamp - interval '${totalDays}' day, '%Y/%m/%d/%H')
      AND from_iso8601_timestamp(\`timestamp\`) >= current_timestamp - interval '${totalDays}' day
      AND identity.arn IS NOT NULL
      AND identity.arn != ''
    GROUP BY 1, 2
  `;
}

export function parseInvocationCountRow(
  data: { VarCharValue?: string }[],
  rowNumber: number
): DailyInvocationCount {
  if (!data || data.length !== 6) {
    throw new Error(`Invalid Athena invocation-count row ${rowNumber}: expected 6 columns`);
  }
  const principalArn = required(data[0].VarCharValue, 'principal_arn', rowNumber);
  const day = required(data[1].VarCharValue, 'day', rowNumber);
  const rawCount = required(data[2].VarCharValue, 'invocation_count', rowNumber);
  const models = (data[3].VarCharValue ?? '')
    .split(',')
    .map((model) => model.trim())
    .filter(Boolean);
  const firstSeen = required(data[4].VarCharValue, 'first_seen', rowNumber);
  const lastSeen = required(data[5].VarCharValue, 'last_seen', rowNumber);

  if (!DAY_PATTERN.test(day) || Number.isNaN(Date.parse(`${day}T00:00:00Z`))) {
    throw new Error(`Invalid Athena invocation-count row ${rowNumber}: day must be yyyy-MM-dd`);
  }
  if (!/^\d+$/.test(rawCount)) {
    throw new Error(
      `Invalid Athena invocation-count row ${rowNumber}: invocation_count must be an integer`
    );
  }
  const count = Number(rawCount);
  if (!Number.isSafeInteger(count) || count < 1) {
    throw new Error(
      `Invalid Athena invocation-count row ${rowNumber}: invocation_count must be positive`
    );
  }
  for (const [name, value] of [
    ['first_seen', firstSeen],
    ['last_seen', lastSeen],
  ] as const) {
    if (Number.isNaN(Date.parse(value))) {
      throw new Error(
        `Invalid Athena invocation-count row ${rowNumber}: ${name} must be a timestamp`
      );
    }
  }

  return { principalArn, day, count, models, firstSeen, lastSeen };
}

function utcDayStart(time: number): number {
  return Date.parse(`${new Date(time).toISOString().slice(0, 10)}T00:00:00Z`);
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

// One record per principal whose worst evaluation-window day crossed the
// threshold: the principal's baseline mean + INVOCATION_DEVIATIONS standard
// deviations (never below INVOCATION_MIN_COUNT), or the fixed cold-start
// floor. A principal with a zero baseline that crosses the floor is a first
// use — the credential shape worth looking at first — everything else is a
// volume spike. Baseline days with no activity count as zero.
export function detectInvocationSpikes(
  rows: DailyInvocationCount[],
  now: Date = new Date()
): AnomalyRecord[] {
  if (rows.length === 0) return [];

  const evalStart = utcDayStart(now.getTime()) - (INVOCATION_EVAL_DAYS - 1) * DAY_MS;
  const baselineEnd = evalStart - DAY_MS;
  const earliest = Math.min(...rows.map((row) => Date.parse(`${row.day}T00:00:00Z`)));
  const baselineSpan = Math.max(
    0,
    Math.min(INVOCATION_BASELINE_DAYS, Math.floor((baselineEnd - earliest) / DAY_MS) + 1)
  );
  const coldStart = baselineSpan < INVOCATION_MIN_BASELINE_DAYS;

  const groups = new Map<string, DailyInvocationCount[]>();
  for (const row of rows) {
    groups.set(row.principalArn, [...(groups.get(row.principalArn) ?? []), row]);
  }

  const records: AnomalyRecord[] = [];
  for (const group of groups.values()) {
    const dailyBaseline = new Map<number, number>();
    for (const row of group) {
      const dayMs = Date.parse(`${row.day}T00:00:00Z`);
      if (dayMs >= evalStart || dayMs < baselineEnd - (INVOCATION_BASELINE_DAYS - 1) * DAY_MS) {
        continue;
      }
      dailyBaseline.set(dayMs, (dailyBaseline.get(dayMs) ?? 0) + row.count);
    }
    const counts = Array.from({ length: INVOCATION_BASELINE_DAYS }, (_, index) => {
      return dailyBaseline.get(baselineEnd - index * DAY_MS) ?? 0;
    });
    const mean = counts.reduce((a, b) => a + b, 0) / counts.length;
    const variance = counts.reduce((sum, count) => sum + (count - mean) ** 2, 0) / counts.length;
    const stddev = Math.sqrt(variance);

    const evaluation = group.filter((row) => Date.parse(`${row.day}T00:00:00Z`) >= evalStart);
    if (evaluation.length === 0) continue;
    const worst = evaluation.reduce((best, row) => (row.count > best.count ? row : best));

    const effectiveStddev = Math.max(stddev, mean * INVOCATION_STDDEV_FLOOR_RATIO);
    const threshold = coldStart
      ? INVOCATION_COLD_START_THRESHOLD
      : Math.max(INVOCATION_MIN_COUNT, mean + INVOCATION_DEVIATIONS * effectiveStddev);
    if (worst.count < threshold) continue;

    const firstUse = !coldStart && mean === 0;
    const detail = worst.models.length > 0 ? `models: ${worst.models.join(', ')}` : undefined;
    records.push({
      type: firstUse ? 'AI_INVOCATION_FIRST_USE' : 'AI_INVOCATION_VOLUME_SPIKE',
      principalArn: worst.principalArn,
      sourceIp: '',
      eventCount: worst.count,
      firstSeen: worst.firstSeen,
      lastSeen: worst.lastSeen,
      baselineMean: round2(mean),
      baselineStddev: round2(stddev),
      baselineDays: baselineSpan,
      basis: coldStart ? 'cold-start' : 'baseline',
      ...(stddev > 0 ? { deviation: round2((worst.count - mean) / stddev) } : {}),
      ...(detail ? { detail: detail.slice(0, MAX_ANOMALY_DETAIL) } : {}),
    });
  }
  return records;
}

function required(value: string | undefined, name: string, rowNumber: number): string {
  const normalized = value?.trim();
  if (!normalized) {
    throw new Error(`Invalid Athena invocation-count row ${rowNumber}: ${name} is required`);
  }
  return normalized;
}
