import { AthenaClient } from '@aws-sdk/client-athena';
import { fetchAthenaRows, startAthenaQuery, waitForAthenaQuery } from '../shared/athena-query';
import { DynamoDBClient, BatchWriteItemCommand } from '@aws-sdk/client-dynamodb';
import { ThreatIndicatorStore } from '@khalifa/risk-engine';
import { marshall } from '@aws-sdk/util-dynamodb';
import type { AttributeValue } from '@aws-sdk/client-dynamodb';
import { Logger } from '../shared/types';
import {
  buildEndpointQuery,
  buildTrafficQuery,
  DEFAULT_OBSERVATION_DAYS,
  ENDPOINTS_PER_INTERFACE,
  MAX_OBSERVATIONS,
  MAX_ENDPOINT_ROWS,
  parseEndpointRow,
  parseTrafficRow,
  validateEndpointsPerInterface,
  validateObservationDays,
  type TrafficEndpoint,
  type TrafficObservation,
} from './src/queries';

// Observed reachability: VPC flow logs (ACCEPT flows) per network interface,
// written to a DynamoDB cache the collector reads when it collects instances.
// Reachability confidence becomes observed AND configured: configured exposure
// says where an attacker could reach, an accepted flow says where traffic
// actually went — and the second, bounded aggregation records *which remote
// endpoints* sent that traffic, so an attack path can cite observed traffic on
// a specific hop. Cost bounds: one extra Athena query over the same window,
// top-ENDPOINTS_PER_INTERFACE remote senders per interface, a parsed-row cap,
// and a failure in the endpoint query degrades to observations without
// endpoints rather than failing the run. Optional and cost-gated — the Glue
// table and the CronJob only exist when the operator points them at a
// flow-log bucket (suspend: true by default).
const logger = new Logger('flow-log-analyzer');
const defaultAthenaClient = new AthenaClient({
  region: process.env.AWS_REGION || 'us-east-1',
});
const defaultDynamoClient = new DynamoDBClient({
  region: process.env.AWS_REGION || 'us-east-1',
});

// Stale observations expire: the collector never reads one older than the TTL
// because the row is gone.
export const OBSERVATION_TTL_DAYS = 30;
const BATCH_SIZE = 25;
const MAX_BATCH_ATTEMPTS = 5;
const BATCH_BASE_DELAY_MS = 100;

interface AnalyzerEvent {
  days?: number;
}

interface AnalyzerConfig {
  athenaDatabase: string;
  athenaWorkgroup: string;
  athenaResultsLocation: string;
  trafficObservationsTable: string;
  /** Empty disables known-bad endpoint matching. */
  threatIndicatorsTable: string;
  observationDays: number;
  endpointsPerInterface: number;
}

interface AnalyzerDependencies {
  athenaClient: AthenaClient;
  dynamoClient: DynamoDBClient;
  sleep: (milliseconds: number) => Promise<void>;
  now: () => Date;
  /** Injectable so tests never touch the indicator store. */
  findIndicators?: (addresses: string[]) => Promise<Set<string>>;
  signal?: AbortSignal;
}

export interface FlowLogAnalysisResult {
  observations: number;
  endpoints: number;
  iocContacts: number;
  truncated: boolean;
  endpointsTruncated: boolean;
  queryExecutionId: string;
  endpointsQueryExecutionId?: string;
}

export function normalizeAthenaResultsLocation(value: string | undefined): string {
  const location = value?.trim();
  if (!location) throw new Error('ATHENA_RESULTS_S3_LOCATION is required');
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
  return `s3://${parsed.hostname}${parsed.pathname.replace(/\/+$/, '')}/`;
}

function loadConfig(environment: NodeJS.ProcessEnv): AnalyzerConfig {
  return {
    athenaDatabase: (environment.ATHENA_DATABASE || 'khalifa_cloudtrail_db').trim(),
    athenaWorkgroup: environment.ATHENA_WORKGROUP || 'khalifa-cloudtrail-analysis',
    athenaResultsLocation: normalizeAthenaResultsLocation(environment.ATHENA_RESULTS_S3_LOCATION),
    trafficObservationsTable: environment.TRAFFIC_OBSERVATIONS_TABLE || 'TrafficObservations',
    threatIndicatorsTable: environment.THREAT_INDICATORS_TABLE?.trim() || '',
    observationDays: validateObservationDays(
      environment.FLOW_LOG_DAYS ?? DEFAULT_OBSERVATION_DAYS,
      'FLOW_LOG_DAYS'
    ),
    endpointsPerInterface: validateEndpointsPerInterface(
      Number(environment.ENDPOINTS_PER_INTERFACE ?? ENDPOINTS_PER_INTERFACE)
    ),
  };
}

export async function analyzeFlowLogs(
  event: AnalyzerEvent = {},
  dependencyOverrides: Partial<AnalyzerDependencies> = {},
  environment: NodeJS.ProcessEnv = process.env
): Promise<FlowLogAnalysisResult> {
  const dependencies: AnalyzerDependencies = {
    athenaClient: defaultAthenaClient,
    dynamoClient: defaultDynamoClient,
    sleep: (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)),
    now: () => new Date(),
    ...dependencyOverrides,
  };
  const config = loadConfig(environment);
  const days = validateObservationDays(event.days ?? config.observationDays);
  logger.info(`Starting flow-log analysis for last ${days} days`);

  const queryExecutionId = await startAthenaQuery(
    buildTrafficQuery(config.athenaDatabase, days),
    config,
    dependencies.athenaClient
  );
  await waitForAthenaQuery(
    queryExecutionId,
    dependencies.athenaClient,
    dependencies.sleep,
    dependencies.signal
  );
  const rows = await fetchAthenaRows(queryExecutionId, dependencies.athenaClient);
  const parsed = rows.map((row, index) => parseTrafficRow(row.Data || [], index + 2));
  const truncated = parsed.length > MAX_OBSERVATIONS;
  if (truncated) {
    logger.warn('Traffic observations truncated', { limit: MAX_OBSERVATIONS, rows: parsed.length });
  }
  const observations = parsed.slice(0, MAX_OBSERVATIONS);

  const endpointEvidence = await collectEndpointEvidence(config, days, dependencies);
  const iocContacts = await annotateThreatIntel(endpointEvidence.endpoints, dependencies, config);

  await writeObservations(
    observations,
    days,
    config.trafficObservationsTable,
    dependencies.dynamoClient,
    dependencies.sleep,
    dependencies.now(),
    endpointEvidence.endpoints
  );
  logger.info(
    `Wrote ${observations.length} traffic observations with ${endpointEvidence.count} endpoint citations (${iocContacts} known-bad)`
  );
  return {
    observations: observations.length,
    endpoints: endpointEvidence.count,
    iocContacts,
    truncated,
    endpointsTruncated: endpointEvidence.truncated,
    queryExecutionId,
    ...(endpointEvidence.queryExecutionId
      ? { endpointsQueryExecutionId: endpointEvidence.queryExecutionId }
      : {}),
  };
}

interface EndpointEvidence {
  endpoints: Map<string, TrafficEndpoint[]>;
  count: number;
  truncated: boolean;
  queryExecutionId?: string;
}

// Bounded and failure-tolerant: the endpoint query is the second Athena scan
// of the run, and when it fails the observations are still written without
// citations — the hop evidence is an enrichment, never a dependency.
async function collectEndpointEvidence(
  config: AnalyzerConfig,
  days: number,
  dependencies: AnalyzerDependencies
): Promise<EndpointEvidence> {
  const endpoints = new Map<string, TrafficEndpoint[]>();
  try {
    const queryExecutionId = await startAthenaQuery(
      buildEndpointQuery(config.athenaDatabase, days, config.endpointsPerInterface),
      config,
      dependencies.athenaClient
    );
    await waitForAthenaQuery(
      queryExecutionId,
      dependencies.athenaClient,
      dependencies.sleep,
      dependencies.signal
    );
    const rows = await fetchAthenaRows(queryExecutionId, dependencies.athenaClient);
    const parsed = rows.map((row, index) => parseEndpointRow(row.Data || [], index + 2));
    const truncated = parsed.length > MAX_ENDPOINT_ROWS;
    if (truncated) {
      logger.warn('Endpoint rows truncated', { limit: MAX_ENDPOINT_ROWS, rows: parsed.length });
    }
    let count = 0;
    for (const endpoint of parsed.slice(0, MAX_ENDPOINT_ROWS)) {
      const list = endpoints.get(endpoint.interfaceId) ?? [];
      if (list.length >= config.endpointsPerInterface) continue;
      list.push(endpoint);
      endpoints.set(endpoint.interfaceId, list);
      count += 1;
    }
    return { endpoints, count, truncated, queryExecutionId };
  } catch (error) {
    logger.warn('Endpoint aggregation unavailable; writing observations without citations', {
      error: error instanceof Error ? error.message : String(error),
    });
    return { endpoints, count: 0, truncated: false };
  }
}

// Known-bad endpoint matching: the observed remote senders are looked up in
// the threat-indicator store the scheduled feeds and operator lists share, and
// matches are marked on the citations. Best-effort: an unreadable store leaves
// the citations unflagged and never fails the run; lookups are bounded like
// every other read in the runner.
const MAX_INDICATOR_LOOKUPS = 500;

export async function annotateThreatIntel(
  endpoints: Map<string, TrafficEndpoint[]>,
  dependencies: AnalyzerDependencies,
  config: AnalyzerConfig
): Promise<number> {
  const all = [...endpoints.values()].flat();
  if (all.length === 0) return 0;
  const lookup =
    dependencies.findIndicators ??
    (config.threatIndicatorsTable
      ? indicatorLookup(new ThreatIndicatorStore(config.threatIndicatorsTable))
      : undefined);
  if (!lookup) return 0;

  const unique = [...new Set(all.map((endpoint) => endpoint.remoteAddress))];
  const addresses = unique.slice(0, MAX_INDICATOR_LOOKUPS);
  try {
    const found = await lookup(addresses);
    if (unique.length > addresses.length) {
      logger.warn('Threat-intel endpoint lookup truncated', {
        looked: addresses.length,
        unique: unique.length,
      });
    }
    if (found.size === 0) return 0;
    let matched = 0;
    for (const endpoint of all) {
      if (!found.has(endpoint.remoteAddress)) continue;
      endpoint.iocContact = true;
      matched += 1;
    }
    return matched;
  } catch (error) {
    logger.warn('Threat-intel endpoint lookup failed; citations stay unflagged', {
      error: error instanceof Error ? error.message : String(error),
    });
    return 0;
  }
}

function indicatorLookup(
  store: ThreatIndicatorStore
): (addresses: string[]) => Promise<Set<string>> {
  return async (addresses) => {
    const found = await store.find(addresses.map((value) => ({ type: 'ip' as const, value })));
    return new Set(
      found.filter((indicator) => indicator.type === 'ip').map((indicator) => indicator.value)
    );
  };
}

export const handler = async (event: AnalyzerEvent = {}): Promise<FlowLogAnalysisResult> =>
  analyzeFlowLogs(event);

export function observationItems(
  observations: TrafficObservation[],
  windowDays: number,
  observedAt: Date,
  endpoints?: Map<string, TrafficEndpoint[]>
): Record<string, AttributeValue>[] {
  const nowSeconds = Math.floor(observedAt.getTime() / 1000);
  return observations.map((observation) => {
    const citations = (endpoints?.get(observation.interfaceId) ?? []).map((endpoint) => ({
      address: endpoint.remoteAddress,
      bytes: endpoint.bytes,
      flows: endpoint.flows,
      last_seen: endpoint.lastSeen,
      ...(endpoint.iocContact ? { ioc_contact: true } : {}),
    }));
    return marshall({
      interface_id: observation.interfaceId,
      account_id: observation.accountId,
      region: observation.region,
      packets: observation.packets,
      bytes: observation.bytes,
      flows: observation.flows,
      first_seen: observation.firstSeen,
      last_seen: observation.lastSeen,
      window_days: windowDays,
      observed_at: observedAt.toISOString(),
      expires_at: nowSeconds + OBSERVATION_TTL_DAYS * 86_400,
      ...(citations.length > 0 ? { endpoints: citations } : {}),
    }) as Record<string, AttributeValue>;
  });
}

async function writeObservations(
  observations: TrafficObservation[],
  windowDays: number,
  tableName: string,
  dynamoClient: DynamoDBClient,
  sleep: (milliseconds: number) => Promise<void>,
  observedAt: Date,
  endpoints?: Map<string, TrafficEndpoint[]>
): Promise<void> {
  const items = observationItems(observations, windowDays, observedAt, endpoints);
  for (let index = 0; index < items.length; index += BATCH_SIZE) {
    const batch = items.slice(index, index + BATCH_SIZE);
    let attempt = 0;
    for (;;) {
      attempt += 1;
      try {
        const result = await dynamoClient.send(
          new BatchWriteItemCommand({
            RequestItems: {
              [tableName]: batch.map((Item) => ({ PutRequest: { Item } })),
            },
          })
        );
        const unprocessed = result.UnprocessedItems?.[tableName] ?? [];
        if (unprocessed.length === 0) break;
        if (attempt >= MAX_BATCH_ATTEMPTS) {
          throw new Error(
            `DynamoDB left ${unprocessed.length} traffic observations unprocessed after ${attempt} attempts`
          );
        }
        await sleep(BATCH_BASE_DELAY_MS * 2 ** (attempt - 1));
      } catch (error) {
        if (attempt >= MAX_BATCH_ATTEMPTS) throw error;
        await sleep(BATCH_BASE_DELAY_MS * 2 ** (attempt - 1));
      }
    }
  }
}
