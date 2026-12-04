import { AthenaClient, type Row } from '@aws-sdk/client-athena';
import {
  fetchAthenaRows,
  runAthenaRows,
  startAthenaQuery,
  waitForAthenaQuery,
} from '../shared/athena-query';
import {
  BatchGetItemCommand,
  BatchWriteItemCommand,
  DynamoDBClient,
  type WriteRequest,
} from '@aws-sdk/client-dynamodb';
import { marshall, unmarshall } from '@aws-sdk/util-dynamodb';
import { randomUUID } from 'crypto';
import { NeptuneRuntimeClient } from '@khalifa/risk-engine';
import type { GraphNode, GraphReconcile } from '../shared/types';
import { Logger } from '../shared/types';
import type { GraphSubmitter } from '../shared/graph-scan';
import {
  assertAthenaDatabase,
  buildAnomalyQueries,
  buildAnomalyNodes,
  detectShadowAiUsage,
  parseAiPrincipalAllowlist,
  parseAnomalyRow,
  parseCanaryPrincipalArns,
  partitionWindow,
  reconcileAnomalies,
  type AnomalyRecord,
} from './src/anomalies';
import { detectDeniedSpikes, parseDeniedCountRow } from './src/baseline';
import { BLAST_RADIUS_WEIGHTS, fetchBlastRadii, type BlastRadius } from './src/blast-radius';
import {
  baselineWindowBounds,
  buildBaselineItems,
  buildBaselineQueries,
  buildRecentDeniedQuery,
  buildRecentReadsQuery,
  deniedAnomalies,
  parseBaselineActivityRow,
  parseBaselineHourRow,
  parseBaselineIpRow,
  parseBaselineServiceRow,
  parseRecentDeniedRow,
  parseRecentSecretReadRow,
  secretReadAnomalies,
  type PrincipalBaseline,
  type RecentDeniedRow,
  type RecentSecretReadRow,
} from './src/baselines';
import {
  buildInvocationVolumeQuery,
  detectInvocationSpikes,
  parseInvocationCountRow,
} from './src/invocation';

const logger = new Logger('cloudtrail-analyzer');
const defaultAthenaClient = new AthenaClient({
  region: process.env.AWS_REGION || 'us-east-1',
});
const defaultDynamoClient = new DynamoDBClient({
  region: process.env.AWS_REGION || 'us-east-1',
});

const MAX_ANALYSIS_DAYS = 365;
const BATCH_SIZE = 25;
const MAX_BATCH_WRITE_ATTEMPTS = 5;
const BATCH_WRITE_BASE_DELAY_MS = 100;
// Stored baselines outlive a few runs by design so a refresh failure still
// has a profile to compare against; a stale item is ignored after two days.
const BASELINE_TTL_DAYS = 120;
const BASELINE_STALE_AFTER_DAYS = 2;

interface AnalyzerEvent {
  days?: number;
}

interface AnalyzerConfig {
  athenaDatabase: string;
  athenaWorkgroup: string;
  athenaResultsLocation: string;
  accessAnalyzerTable: string;
  behaviorBaselineTable: string;
  neptuneEndpoint: string;
  analysisDays: number;
  graphWriterFunctionName: string;
  graphWriterUrl: string;
  canaryPrincipalArns: string[];
  aiPrincipalAllowlist: string[];
  /**
   * Glue table over the operator's Bedrock invocation logs; empty means the
   * optional model-invocation input is off.
   */
  modelInvocationLogsTable: string;
}

interface AnomalyBatch {
  nodes: GraphNode[];
  reconcile?: GraphReconcile;
  observedAt: string;
}

interface AnalyzerDependencies {
  athenaClient: AthenaClient;
  dynamoClient: DynamoDBClient;
  sleep: (milliseconds: number) => Promise<void>;
  now: () => Date;
  writeAnomalies: (batch: AnomalyBatch) => Promise<{ written: number }>;
  // Injectable so tests never touch Neptune; the default reads the graph with
  // SigV4 against NEPTUNE_ENDPOINT.
  fetchBlastRadii?: (principalArns: string[]) => Promise<Map<string, BlastRadius>>;
  signal?: AbortSignal;
}

export interface CloudTrailUsageRecord {
  principalArn: string;
  eventSource: string;
  eventName: string;
  eventCount: number;
  lastUsed: string;
}

const defaultDependencies: AnalyzerDependencies = {
  athenaClient: defaultAthenaClient,
  dynamoClient: defaultDynamoClient,
  sleep: (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)),
  now: () => new Date(),
  writeAnomalies: (batch) => invokeGraphWriterForAnomalies(batch),
};

async function invokeGraphWriterForAnomalies(batch: AnomalyBatch): Promise<{ written: number }> {
  const { invokeGraphWriter } = await import('../shared/graph-writer-client');
  const result = await invokeGraphWriter({
    nodes: batch.nodes,
    edges: [],
    observedAt: batch.observedAt,
    reconcile: batch.reconcile,
  });
  return { written: result.written };
}

export interface AnalyzeResult {
  recordsProcessed: number;
  queryExecutionId: string;
  anomalies: number;
}

export async function analyzeCloudTrail(
  event: AnalyzerEvent = {},
  dependencyOverrides: Partial<AnalyzerDependencies> = {},
  environment: NodeJS.ProcessEnv = process.env
): Promise<AnalyzeResult> {
  const dependencies = { ...defaultDependencies, ...dependencyOverrides };
  const config = loadConfig(environment);
  const days = validateAnalysisDays(event.days ?? config.analysisDays, 'days');
  logger.info(`Starting CloudTrail analysis for last ${days} days`);

  try {
    const queryExecutionId = await startAthenaQuery(
      buildUsageQuery(days, config.athenaDatabase),
      config,
      dependencies.athenaClient
    );
    logger.info(`Athena query started: ${queryExecutionId}`);

    await waitForAthenaQuery(
      queryExecutionId,
      dependencies.athenaClient,
      dependencies.sleep,
      dependencies.signal
    );

    const results = await fetchQueryResults(queryExecutionId, dependencies.athenaClient);
    logger.info(`Query returned ${results.length} records`);

    const recordsProcessed = await writeResultsToDynamo(
      results,
      config.accessAnalyzerTable,
      dependencies.dynamoClient,
      dependencies.sleep,
      dependencies.now
    );

    const anomalies = await detectAnomalies(days, config, dependencies);

    return { recordsProcessed, queryExecutionId, anomalies };
  } finally {
    await closeAnalyzerGraphClient();
  }
}

export const handler = async (
  event: AnalyzerEvent = {}
): Promise<{ recordsProcessed: number; queryExecutionId: string }> => analyzeCloudTrail(event);

export function normalizeAthenaResultsLocation(value: string | undefined): string {
  const location = value?.trim();
  if (!location) {
    throw new Error('ATHENA_RESULTS_S3_LOCATION is required');
  }

  let parsed: URL;
  try {
    parsed = new URL(location);
  } catch {
    throw new Error('ATHENA_RESULTS_S3_LOCATION must be a valid s3:// URI');
  }

  if (
    parsed.protocol !== 's3:' ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error('ATHENA_RESULTS_S3_LOCATION must be a valid s3:// URI');
  }

  const path = parsed.pathname.replace(/\/+$/, '');
  return `s3://${parsed.hostname}${path}/`;
}

export function validateAnalysisDays(value: unknown, name = 'days'): number {
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d+$/.test(value.trim())
        ? Number(value)
        : Number.NaN;

  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_ANALYSIS_DAYS) {
    throw new Error(`${name} must be an integer between 1 and ${MAX_ANALYSIS_DAYS}`);
  }

  return parsed;
}

function loadConfig(environment: NodeJS.ProcessEnv): AnalyzerConfig {
  return {
    athenaDatabase: validateAthenaDatabase(environment.ATHENA_DATABASE || 'khalifa_cloudtrail_db'),
    athenaWorkgroup: environment.ATHENA_WORKGROUP || 'khalifa-cloudtrail-analysis',
    athenaResultsLocation: normalizeAthenaResultsLocation(environment.ATHENA_RESULTS_S3_LOCATION),
    accessAnalyzerTable: environment.ACCESS_ANALYZER_TABLE || 'AccessAnalyzerCache',
    behaviorBaselineTable: environment.BEHAVIOR_BASELINE_TABLE || 'BehaviorBaselines',
    neptuneEndpoint: environment.NEPTUNE_ENDPOINT || '',
    analysisDays: validateAnalysisDays(environment.ANALYSIS_DAYS || '90', 'ANALYSIS_DAYS'),
    graphWriterFunctionName: environment.GRAPH_WRITER_FUNCTION_NAME || '',
    graphWriterUrl: environment.GRAPH_WRITER_URL?.trim() || '',
    canaryPrincipalArns: parseCanaryPrincipalArns(environment.CANARY_PRINCIPAL_ARNS),
    aiPrincipalAllowlist: parseAiPrincipalAllowlist(environment.AI_PRINCIPAL_ALLOWLIST),
    modelInvocationLogsTable: environment.MODEL_INVOCATION_LOGS_TABLE?.trim() || '',
  };
}

export function validateAthenaDatabase(value: string): string {
  return assertAthenaDatabase(value.trim());
}

function buildUsageQuery(days: number, database: string): string {
  return `
    SELECT
      useridentity.arn AS principal_arn,
      eventsource,
      eventname,
      COUNT(*) AS event_count,
      MAX(eventtime) AS last_used
    FROM ${database}.cloudtrail_logs
    WHERE ${partitionWindow(days)}
      AND from_iso8601_timestamp(eventtime) >= current_timestamp - interval '${days}' day
      AND useridentity.arn IS NOT NULL
      AND useridentity.arn != ''
      AND eventsource NOT IN (
        'elasticloadbalancing.amazonaws.com',
        'monitoring.amazonaws.com',
        'logs.amazonaws.com'
      )
    GROUP BY useridentity.arn, eventsource, eventname
    ORDER BY event_count DESC
  `;
}

// The shared Athena run-loop: start, poll to completion, then page the raw
// rows (one header row skipped per page).
function runAnalyzerQuery(
  query: string,
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies
): Promise<Row[]> {
  return runAthenaRows(
    query,
    config,
    dependencies.athenaClient,
    dependencies.sleep,
    dependencies.signal
  );
}

async function fetchQueryResults(
  executionId: string,
  athenaClient: AthenaClient
): Promise<CloudTrailUsageRecord[]> {
  const rows = await fetchAthenaRows(executionId, athenaClient);
  return rows.map((row, index) => parseResultRow(row, index + 2));
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000;
}

let neptuneClient: NeptuneRuntimeClient | null = null;

function getNeptuneSubmitter(endpoint: string): GraphSubmitter {
  neptuneClient ??= new NeptuneRuntimeClient({
    endpoint,
    region: process.env.AWS_REGION,
  });
  return neptuneClient;
}

/** Closes the SigV4 graph connection; the one-shot EKS runtime needs this or
 *  the CronJob pod never exits. The Lambda path reconnects on its next run. */
export async function closeAnalyzerGraphClient(): Promise<void> {
  const open = neptuneClient;
  neptuneClient = null;
  if (open) await open.close();
}

// Joint scoring: a deviation — a stored-baseline deviationScore or an
// invocation-volume deviation — is weighted by the principal's CIEM blast
// radius so a deviating principal that is admin — or can escalate to one —
// ranks above a deviating principal that is not. Fail-soft: an unreadable
// graph leaves every radius 'unknown' (a documented middle weight), never a
// silent 'none' that would flatten the ranking.
async function applyBlastRadii(
  records: AnomalyRecord[],
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies
): Promise<AnomalyRecord[]> {
  const principals = [
    ...new Set(
      records
        .filter((record) => record.deviation !== undefined || record.deviationScore !== undefined)
        .map((record) => record.principalArn)
    ),
  ];
  if (principals.length === 0) return records;

  let radii = new Map<string, BlastRadius>();
  try {
    const reader =
      dependencies.fetchBlastRadii ??
      ((arns: string[]) => fetchBlastRadii(getNeptuneSubmitter(config.neptuneEndpoint), arns));
    radii = await reader(principals);
  } catch (error) {
    logger.warn(
      `Blast radius read failed; deviations rank as unknown: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  return records.map((record) => {
    const deviation = record.deviationScore ?? record.deviation;
    if (deviation === undefined) return record;
    const radius = radii.get(record.principalArn) ?? 'unknown';
    return {
      ...record,
      principalBlastRadius: radius,
      deviationFactor: round3(deviation * BLAST_RADIUS_WEIGHTS[radius]),
    };
  });
}

async function runRecentSecretReads(
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies
): Promise<RecentSecretReadRow[]> {
  const rows = await runAnalyzerQuery(
    buildRecentReadsQuery(config.athenaDatabase).sql,
    config,
    dependencies
  );
  return rows.map((row, index) => parseRecentSecretReadRow(row.Data || [], index + 2));
}

async function runRecentDenied(
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies
): Promise<RecentDeniedRow[]> {
  const rows = await runAnalyzerQuery(
    buildRecentDeniedQuery(config.athenaDatabase).sql,
    config,
    dependencies
  );
  return rows.map((row, index) => parseRecentDeniedRow(row.Data || [], index + 2));
}

// Refresh the stored per-principal baselines from the baseline window, then
// fall back to the stored items (while still fresh) when the refresh fails;
// an unreadable store leaves the fixed cold-start thresholds in charge.
async function refreshBaselines(
  days: number,
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies,
  principals: string[]
): Promise<Map<string, PrincipalBaseline>> {
  const now = dependencies.now();
  try {
    const rows: Row[][] = [];
    for (const query of buildBaselineQueries(config.athenaDatabase, days)) {
      rows.push(await runAnalyzerQuery(query.sql, config, dependencies));
    }
    const activity = rows[0].map((row, index) =>
      parseBaselineActivityRow(row.Data || [], index + 2)
    );
    const ips = rows[1].map((row, index) => parseBaselineIpRow(row.Data || [], index + 2));
    const services = rows[2].map((row, index) =>
      parseBaselineServiceRow(row.Data || [], index + 2)
    );
    const hours = rows[3].map((row, index) => parseBaselineHourRow(row.Data || [], index + 2));

    const items = buildBaselineItems(
      { activity, ips, services, hours },
      {
        ...baselineWindowBounds(days, now),
        updatedAt: now.toISOString(),
        ttl: Math.floor(now.getTime() / 1000) + BASELINE_TTL_DAYS * 86400,
      }
    );
    if (items.length > 0) {
      await writeBaselineItems(items, config.behaviorBaselineTable, dependencies);
    }
    logger.info(`Behavior baselines refreshed for ${items.length} principals`);
    return new Map(items.map((item) => [item.principalArn, item]));
  } catch (error) {
    logger.error(
      `Baseline refresh failed; reading stored baselines instead: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  try {
    const stored = await readBaselines(config.behaviorBaselineTable, dependencies, principals, now);
    logger.warn(`Using ${stored.size} stored baseline(s) after a refresh failure`);
    return stored;
  } catch (error) {
    logger.error(
      `Stored baselines unreadable; secret reads fall back to fixed thresholds: ${error instanceof Error ? error.message : String(error)}`
    );
    return new Map();
  }
}

async function writeBaselineItems(
  items: PrincipalBaseline[],
  tableName: string,
  dependencies: AnalyzerDependencies
): Promise<void> {
  for (let i = 0; i < items.length; i += BATCH_SIZE) {
    const requests = items.slice(i, i + BATCH_SIZE).map<WriteRequest>((item) => ({
      PutRequest: { Item: marshall(item) },
    }));
    await writeBatchWithRetry(requests, tableName, dependencies.dynamoClient, dependencies.sleep);
  }
}

async function readBaselines(
  tableName: string,
  dependencies: AnalyzerDependencies,
  principals: string[],
  now: Date
): Promise<Map<string, PrincipalBaseline>> {
  const baselines = new Map<string, PrincipalBaseline>();
  const staleAfter = now.getTime() - BASELINE_STALE_AFTER_DAYS * 86_400_000;
  for (let i = 0; i < principals.length; i += 100) {
    const keys = principals.slice(i, i + 100).map((principalArn) => ({
      principalArn: { S: principalArn },
    }));
    const response = await dependencies.dynamoClient.send(
      new BatchGetItemCommand({ RequestItems: { [tableName]: { Keys: keys } } })
    );
    for (const raw of response.Responses?.[tableName] ?? []) {
      const item = unmarshall(raw) as PrincipalBaseline;
      if (Date.parse(item.updatedAt) < staleAfter) continue;
      baselines.set(item.principalArn, item);
    }
  }
  return baselines;
}

async function detectAnomalies(
  days: number,
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies
): Promise<number> {
  if (!config.graphWriterFunctionName.trim() && !config.graphWriterUrl.trim()) {
    logger.warn(
      'GRAPH_WRITER_FUNCTION_NAME and GRAPH_WRITER_URL are unset; skipping anomaly persistence'
    );
    return 0;
  }

  const observedAt = dependencies.now().toISOString();
  const runId = randomUUID();
  let written = 0;
  // Principal+IP pairs the per-day detector already flagged: the stored
  // profile's weekly view skips them, so one incident never writes twice.
  const perDayDeniedPairs = new Set<string>();

  const writeNodes = async (records: AnomalyRecord[]): Promise<void> => {
    if (records.length === 0) return;
    const result = await dependencies.writeAnomalies({
      nodes: buildAnomalyNodes(records, runId, observedAt),
      observedAt,
    });
    written += result.written;
  };

  for (const anomalyQuery of buildAnomalyQueries(
    config.athenaDatabase,
    days,
    config.canaryPrincipalArns
  )) {
    const rows = await runAnalyzerQuery(anomalyQuery.sql, config, dependencies);
    // The denied-spike query returns daily counts, not finished anomalies:
    // the deviation decision (baseline mean and spread, floor, cold-start
    // fallback) runs here so it is testable against historical windows.
    let records: AnomalyRecord[];
    if (anomalyQuery.type === 'ACCESS_DENIED_SPIKE') {
      records = detectDeniedSpikes(
        rows.map((row, index) => parseDeniedCountRow(row.Data || [], index + 2)),
        new Date(observedAt)
      );
      for (const record of records) {
        perDayDeniedPairs.add(`${record.principalArn}\0${record.sourceIp}`);
      }
    } else {
      const parsed = rows.map((row, index) =>
        parseAnomalyRow(anomalyQuery.type, row.Data || [], index + 2)
      );
      // Shadow-AI allowlisting runs here so a role entry covers its
      // assumed-role sessions; the SQL groups those sessions canonically.
      records =
        anomalyQuery.type === 'SHADOW_AI_USAGE'
          ? detectShadowAiUsage(parsed, config.aiPrincipalAllowlist)
          : parsed;
    }
    records = await applyBlastRadii(records, config, dependencies);
    logger.info(`Anomaly query ${anomalyQuery.type} returned ${records.length} records`);
    await writeNodes(records);
  }

  // Stored-baseline deviations: the recent week measured against each
  // principal's own stored history, refreshed first so the comparison uses
  // the latest. Secret reads are scored from the profile; denied spikes keep
  // the per-day detector above and add the profile's weekly view for the
  // pairs it did not flag.
  const [recentReads, recentDenied] = [
    await runRecentSecretReads(config, dependencies),
    await runRecentDenied(config, dependencies),
  ];
  const principals = [...new Set([...recentReads, ...recentDenied].map((row) => row.principalArn))];
  const baselines = await refreshBaselines(days, config, dependencies, principals);
  const deviations = await applyBlastRadii(
    [
      ...secretReadAnomalies(recentReads, baselines),
      ...deniedAnomalies(recentDenied, baselines).filter(
        (record) => !perDayDeniedPairs.has(`${record.principalArn}\0${record.sourceIp}`)
      ),
    ],
    config,
    dependencies
  );
  logger.info(`Stored-baseline deviations: ${deviations.length}`);
  await writeNodes(deviations);

  // The model-invocation input is optional and runs only when the deploy
  // module wired the Glue table over the operator's Bedrock invocation logs.
  if (config.modelInvocationLogsTable) {
    const records = await detectInvocationAnomalies(config, dependencies, observedAt);
    logger.info(`Anomaly query AI_INVOCATION_BASELINES returned ${records.length} records`);
    await writeNodes(records);
  } else {
    logger.info('MODEL_INVOCATION_LOGS_TABLE is unset; skipping the model-invocation input');
  }

  await dependencies.writeAnomalies({
    nodes: [],
    reconcile: reconcileAnomalies(runId, observedAt),
    observedAt,
  });

  return written;
}

async function detectInvocationAnomalies(
  config: AnalyzerConfig,
  dependencies: AnalyzerDependencies,
  observedAt: string
): Promise<AnomalyRecord[]> {
  const rows = await runAnalyzerQuery(
    buildInvocationVolumeQuery(config.athenaDatabase, config.modelInvocationLogsTable),
    config,
    dependencies
  );
  const records = detectInvocationSpikes(
    rows.map((row, index) => parseInvocationCountRow(row.Data || [], index + 2)),
    new Date(observedAt)
  );
  return applyBlastRadii(records, config, dependencies);
}

export function parseResultRow(row: Row, rowNumber: number): CloudTrailUsageRecord {
  const columns = row.Data;
  if (!columns || columns.length !== 5) {
    throw new Error(`Invalid Athena result row ${rowNumber}: expected 5 columns`);
  }

  const principalArn = requiredColumn(columns[0].VarCharValue, 'principal_arn', rowNumber);
  const eventSource = requiredColumn(columns[1].VarCharValue, 'eventsource', rowNumber);
  const eventName = requiredColumn(columns[2].VarCharValue, 'eventname', rowNumber);
  const rawEventCount = requiredColumn(columns[3].VarCharValue, 'event_count', rowNumber);
  const lastUsed = requiredColumn(columns[4].VarCharValue, 'last_used', rowNumber);

  if (!/^\d+$/.test(rawEventCount)) {
    throw new Error(`Invalid Athena result row ${rowNumber}: event_count must be an integer`);
  }
  const eventCount = Number(rawEventCount);
  if (!Number.isSafeInteger(eventCount) || eventCount < 1) {
    throw new Error(`Invalid Athena result row ${rowNumber}: event_count must be positive`);
  }
  if (Number.isNaN(Date.parse(lastUsed))) {
    throw new Error(`Invalid Athena result row ${rowNumber}: last_used must be a timestamp`);
  }

  return { principalArn, eventSource, eventName, eventCount, lastUsed };
}

function requiredColumn(value: string | undefined, name: string, rowNumber: number): string {
  const normalized = value?.trim();
  if (!normalized) {
    throw new Error(`Invalid Athena result row ${rowNumber}: ${name} is required`);
  }
  return normalized;
}

async function writeResultsToDynamo(
  results: CloudTrailUsageRecord[],
  tableName: string,
  dynamoClient: DynamoDBClient,
  sleep: (milliseconds: number) => Promise<void>,
  now: () => Date
): Promise<number> {
  const timestamp = now();
  const ttl = Math.floor(timestamp.getTime() / 1000) + 90 * 86400;
  const updatedAt = timestamp.toISOString();

  for (let i = 0; i < results.length; i += BATCH_SIZE) {
    const requests = results.slice(i, i + BATCH_SIZE).map<WriteRequest>((row) => ({
      PutRequest: {
        Item: marshall({
          principalArn: row.principalArn,
          eventSourceEventName: `${row.eventSource}#${row.eventName}`,
          eventSource: row.eventSource,
          eventName: row.eventName,
          lastUsed: row.lastUsed,
          eventCount: row.eventCount,
          ttl,
          updatedAt,
        }),
      },
    }));

    await writeBatchWithRetry(requests, tableName, dynamoClient, sleep);
  }

  return results.length;
}

async function writeBatchWithRetry(
  requests: WriteRequest[],
  tableName: string,
  dynamoClient: DynamoDBClient,
  sleep: (milliseconds: number) => Promise<void>
): Promise<void> {
  let pending = requests;

  for (let attempt = 1; attempt <= MAX_BATCH_WRITE_ATTEMPTS; attempt++) {
    const response = await dynamoClient.send(
      new BatchWriteItemCommand({
        RequestItems: {
          [tableName]: pending,
        },
      })
    );
    pending = response.UnprocessedItems?.[tableName] || [];

    if (pending.length === 0) return;
    if (attempt === MAX_BATCH_WRITE_ATTEMPTS) break;

    await sleep(BATCH_WRITE_BASE_DELAY_MS * 2 ** (attempt - 1));
  }

  throw new Error(
    `DynamoDB batch write exhausted ${MAX_BATCH_WRITE_ATTEMPTS} attempts with ${pending.length} unprocessed item(s)`
  );
}
