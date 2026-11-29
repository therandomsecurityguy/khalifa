import { NeptuneRuntimeClient } from '@khalifa/risk-engine';
import { Logger } from '../shared/types';

// Finding→resource mapping (Phase 6 slice 6a-2, read-only shadow): every
// validated Security Hub finding's resources are looked up in the graph by
// vertex id (vertex ids are resource ARNs), and the finding's own vertex is
// checked the same way. The counters this produces are the evidence the next
// slice needs before anything is enqueued or executed: how often findings are
// already in the graph (collection lag), how many of their resources map, and
// how many match RULE-018's predicates with an exposed primary resource.
//
// Nothing here writes: no graph mutations, no queue messages. A failed mapping
// batch is counted and skipped — it is observability loss, not pipeline
// failure, so it never holds a message for redelivery. All reads are id
// lookups (index-served) in bounded chunks; ids and counts per batch are
// capped so a finding storm cannot become a query storm.
const logger = new Logger('detection-mapping');

export const MAPPING_MAX_FINDINGS_PER_BATCH = 200;
export const MAPPING_MAX_RESOURCE_IDS_PER_BATCH = 500;
export const MAPPING_QUERY_CHUNK = 50;

export interface FindingMappingInput {
  findingId: string;
  accountId: string;
  region?: string;
  severity?: string;
  recordState?: string;
  workflowStatus?: string;
  resourceIds: string[];
}

export interface MappingResult {
  /** Findings considered for mapping inside the caps. */
  findingsMapped: number;
  /** Findings whose own vertex (composite finding ARN) exists in the graph. */
  findingsInGraph: number;
  /** Finding→resource pairs whose resource id exists in the graph. */
  mappedResources: number;
  /** Finding→resource pairs whose resource id is absent from the graph. */
  unmappedResources: number;
  /** Mapped pairs whose resource carries is_internet_exposed. */
  exposedMappedResources: number;
  /** Findings matching RULE-018's predicates with an exposed primary resource. */
  rule018Hints: number;
  /** Findings dropped by a cap or carrying unescapable ids. */
  skippedFindings: number;
  /** Batches abandoned because a graph read failed (0 or 1 per call). */
  failures: number;
}

export interface MappingQueryClient {
  executeQuery(query: string): Promise<any[]>;
}

/** A finding that matches RULE-018 and is already in the graph — a re-run target. */
export interface RunnableTarget {
  findingId: string;
  /** Resource ids of this finding that exist in the graph. */
  resourceIds: string[];
}

export interface MappingOutcome {
  counters: MappingResult;
  runnable: RunnableTarget[];
}

export function emptyMappingResult(): MappingResult {
  return {
    findingsMapped: 0,
    findingsInGraph: 0,
    mappedResources: 0,
    unmappedResources: 0,
    exposedMappedResources: 0,
    rule018Hints: 0,
    skippedFindings: 0,
    failures: 0,
  };
}

export function addMappingResult(into: MappingResult, delta: MappingResult): void {
  into.findingsMapped += delta.findingsMapped;
  into.findingsInGraph += delta.findingsInGraph;
  into.mappedResources += delta.mappedResources;
  into.unmappedResources += delta.unmappedResources;
  into.exposedMappedResources += delta.exposedMappedResources;
  into.rule018Hints += delta.rule018Hints;
  into.skippedFindings += delta.skippedFindings;
  into.failures += delta.failures;
}

export function createMappingClient(endpoint: string, region?: string): NeptuneRuntimeClient {
  return new NeptuneRuntimeClient({ endpoint, region });
}

/**
 * The raw findings array of an accepted Security Hub envelope. Extraction
 * runs after classification, so shapes were validated; the guards here only
 * keep this function total for any caller.
 */
export function securityHubFindings(event: unknown): unknown[] {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return [];
  const detail = (event as Record<string, unknown>).detail;
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return [];
  const findings = (detail as Record<string, unknown>).findings;
  return Array.isArray(findings) ? findings : [];
}

export function extractFindingTarget(finding: unknown): FindingMappingInput | undefined {
  if (!finding || typeof finding !== 'object' || Array.isArray(finding)) return undefined;
  const record = finding as Record<string, unknown>;
  const findingId = record.Id;
  const accountId = record.AwsAccountId;
  if (typeof findingId !== 'string' || typeof accountId !== 'string') return undefined;

  const resources = Array.isArray(record.Resources) ? record.Resources : [];
  const resourceIds = [
    ...new Set(
      resources
        .map((resource) =>
          resource && typeof resource === 'object' && !Array.isArray(resource)
            ? (resource as Record<string, unknown>).Id
            : undefined
        )
        .filter((id): id is string => typeof id === 'string' && !!id.trim() && id === id.trim())
    ),
  ];
  const nested = (value: unknown, field: string): unknown =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)[field]
      : undefined;
  const severity = nested(record.Severity, 'Label');
  const workflowStatus = nested(record.Workflow, 'Status');

  return {
    findingId,
    accountId,
    region: typeof record.Region === 'string' && record.Region ? record.Region : undefined,
    severity: typeof severity === 'string' ? severity : undefined,
    recordState: typeof record.RecordState === 'string' ? record.RecordState : undefined,
    workflowStatus: typeof workflowStatus === 'string' ? workflowStatus : undefined,
    resourceIds,
  };
}

/** Gremlin string literal with backslash and quote escaping. */
export function gremlinLiteral(value: string): string {
  return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

function gremlinSafe(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return false;
  }
  return true;
}

function chunks<T>(items: T[], size: number): T[][] {
  const result: T[][] = [];
  for (let start = 0; start < items.length; start += size) {
    result.push(items.slice(start, start + size));
  }
  return result;
}

async function idsPresent(client: MappingQueryClient, ids: string[]): Promise<Set<string>> {
  const found = new Set<string>();
  for (const chunk of chunks(ids, MAPPING_QUERY_CHUNK)) {
    const rows = await client.executeQuery(
      `g.V().hasId(within(${chunk.map(gremlinLiteral).join(', ')})).id()`
    );
    for (const row of rows) found.add(String(row));
  }
  return found;
}

async function idsExposed(client: MappingQueryClient, ids: string[]): Promise<Set<string>> {
  const found = new Set<string>();
  for (const chunk of chunks(ids, MAPPING_QUERY_CHUNK)) {
    const rows = await client.executeQuery(
      `g.V().hasId(within(${chunk.map(gremlinLiteral).join(', ')})).has('is_internet_exposed', true).id()`
    );
    for (const row of rows) found.add(String(row));
  }
  return found;
}

// The same composite the collector writes: a finding vertex is
// arn:aws:securityhub:<region>:<account>:finding/<finding id>.
function findingVertexId(finding: FindingMappingInput): string {
  return `arn:aws:securityhub:${finding.region}:${finding.accountId}:finding/${finding.findingId}`;
}

// RULE-018's vertex predicates, read from the event instead of the graph; the
// hint is "if this finding is (or becomes) collected, the rule would match it
// through an exposed primary resource".
function rule018Predicate(finding: FindingMappingInput): boolean {
  return (
    (finding.severity === 'CRITICAL' || finding.severity === 'HIGH') &&
    finding.recordState === 'ACTIVE' &&
    finding.workflowStatus !== 'SUPPRESSED' &&
    finding.workflowStatus !== 'RESOLVED'
  );
}

export async function mapSecurityHubFindings(
  findings: FindingMappingInput[],
  client: MappingQueryClient
): Promise<MappingOutcome> {
  const result = emptyMappingResult();
  const outcome: MappingOutcome = { counters: result, runnable: [] };
  if (findings.length === 0) return outcome;

  const considered: FindingMappingInput[] = [];
  const resourceIds = new Set<string>();
  result.skippedFindings = Math.max(0, findings.length - MAPPING_MAX_FINDINGS_PER_BATCH);

  for (const finding of findings.slice(0, MAPPING_MAX_FINDINGS_PER_BATCH)) {
    const unsafe = finding.resourceIds.some((id) => !gremlinSafe(id));
    const pending = finding.resourceIds.filter((id) => !resourceIds.has(id));
    if (unsafe || resourceIds.size + pending.length > MAPPING_MAX_RESOURCE_IDS_PER_BATCH) {
      result.skippedFindings += 1;
      continue;
    }
    for (const id of pending) resourceIds.add(id);
    considered.push(finding);
  }

  try {
    const existing = await idsPresent(client, [...resourceIds]);
    const exposed = existing.size > 0 ? await idsExposed(client, [...existing]) : new Set<string>();
    const inGraph = await idsPresent(
      client,
      considered.filter((finding) => finding.region).map(findingVertexId)
    );

    for (const finding of considered) {
      result.findingsMapped += 1;
      const mapped = finding.resourceIds.filter((id) => existing.has(id));
      result.mappedResources += mapped.length;
      result.unmappedResources += finding.resourceIds.length - mapped.length;
      result.exposedMappedResources += mapped.filter((id) => exposed.has(id)).length;
      if (finding.region && inGraph.has(findingVertexId(finding))) result.findingsInGraph += 1;
      const primary = finding.resourceIds[0];
      if (primary && existing.has(primary) && exposed.has(primary) && rule018Predicate(finding)) {
        result.rule018Hints += 1;
        // Already collected — a run right now can see it; not-yet-collected
        // findings stay counted in rule018Hints only, awaiting the collector.
        if (finding.region && inGraph.has(findingVertexId(finding))) {
          outcome.runnable.push({ findingId: finding.findingId, resourceIds: mapped });
        }
      }
    }
    return outcome;
  } catch (error) {
    logger.warn(
      `Finding mapping failed for this batch; mapping counters skipped: ${error instanceof Error ? error.message : String(error)}`
    );
    return { counters: { ...emptyMappingResult(), failures: 1 }, runnable: [] };
  }
}
