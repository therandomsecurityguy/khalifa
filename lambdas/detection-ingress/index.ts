import {
  DeleteMessageCommand,
  ReceiveMessageCommand,
  SendMessageCommand,
  SQSClient,
} from '@aws-sdk/client-sqs';
import { parseCollectionConfig } from '../shared/account-inventory';
import type { GraphWriter } from '../shared/graph-batch-writer';
import { Logger } from '../shared/types';
import { HEARTBEAT_MIN_INTERVAL_MS, defaultHeartbeatWriter, heartbeatNode } from './heartbeat';
import {
  addMappingResult,
  createMappingClient,
  emptyMappingResult,
  extractFindingTarget,
  mapSecurityHubFindings,
  securityHubFindings,
  type FindingMappingInput,
  type MappingQueryClient,
  type MappingResult,
  type RunnableTarget,
} from './mapping';

// Detection ingress (Phase 6 slice 6a-1, shadow mode): Security Hub findings
// arrive as EventBridge events from the operator-wired rules in the audit
// account, and this worker validates their envelopes and counts what they
// contain. Nothing is written to the graph, no rule runs, and nothing is
// forwarded: the slice exists to prove the wiring and produce honest traffic
// counts before any behavior is attached (docs/phase6-defend-loop.md §3).
// Envelope classification is a pure function so the mapping slice can reuse it
// unchanged.
//
// Failure behavior mirrors the recompute worker: every message whose envelope
// was classified — accepted, rejected, or unmapped — is deleted, because a
// malformed message does not improve on redelivery; a message whose processing
// threw unexpectedly is left for SQS redelivery (and the queue's DLQ) so the
// defect is not silently dropped.
const logger = new Logger('detection-ingress');

export const MAX_FINDINGS_PER_MESSAGE = 100;
export const MAX_RESOURCES_PER_FINDING = 200;
const MAX_FINDING_ID_LENGTH = 512;
const MAX_RESOURCE_ID_LENGTH = 2048;
const MAX_MESSAGES = 10;
const SECURITY_HUB_SOURCE = 'aws.securityhub';
const SECURITY_HUB_DETAIL_TYPE = 'Security Hub Findings - Imported';
const ACCOUNT_ID_PATTERN = /^\d{12}$/;
// Deliberately loose: partitions, regions, and accounts all vary between
// services (S3 ARNs carry neither region nor account), so this only rejects
// values that claim to be ARNs without even the shape of one.
const ARN_PATTERN = /^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]*:.+$/;

/**
 * The collection scope used to classify findings. Explicit account ids are
 * verified directly. Collections that follow organizational units can only
 * enumerate their member accounts through Organizations, which this worker
 * deliberately does not call (no new read on the shared evaluator role): their
 * findings are counted with scope 'unverified' instead of being guessed at.
 */
export interface IngressScope {
  accountIds: ReadonlySet<string>;
  regions: ReadonlySet<string>;
  parentScoped: boolean;
}

export type FindingScope = 'approved' | 'unverified';

export type FindingClassification =
  | { status: 'counted'; accountId: string; scope: FindingScope; resourceCount: number }
  | { status: 'unmapped'; accountId: string; scope: FindingScope; resourceCount: number }
  | { status: 'rejected'; accountId: string; reason: string; resourceCount: number };

export interface EnvelopeClassification {
  status: 'accepted' | 'rejected';
  /** Present when the envelope itself was rejected. */
  reason?: string;
  findings: FindingClassification[];
}

export function detectionIngressScope(environment: NodeJS.ProcessEnv): IngressScope {
  const config = parseCollectionConfig(environment);
  return {
    accountIds: new Set(config.accountIds),
    regions: new Set(config.regions),
    parentScoped: config.parentIds.length > 0,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function rejectedFinding(
  accountId: string,
  reason: string,
  resourceCount = 0
): FindingClassification {
  return { status: 'rejected', accountId, reason, resourceCount };
}

function classifyFinding(finding: unknown, scope: IngressScope): FindingClassification {
  if (!isRecord(finding)) return rejectedFinding('', 'invalid-finding');

  const accountId = typeof finding.AwsAccountId === 'string' ? finding.AwsAccountId : '';
  if (!ACCOUNT_ID_PATTERN.test(accountId)) return rejectedFinding(accountId, 'invalid-account');

  const findingId = finding.Id;
  if (
    typeof findingId !== 'string' ||
    !findingId.trim() ||
    findingId !== findingId.trim() ||
    findingId.length > MAX_FINDING_ID_LENGTH
  ) {
    return rejectedFinding(accountId, 'invalid-finding-id');
  }

  const region = finding.Region;
  if (region !== undefined && typeof region !== 'string') {
    return rejectedFinding(accountId, 'invalid-region');
  }
  if (typeof region === 'string' && region && !scope.regions.has(region)) {
    return rejectedFinding(accountId, 'out-of-scope-region');
  }

  const resources = finding.Resources;
  if (resources !== undefined && !Array.isArray(resources)) {
    return rejectedFinding(accountId, 'invalid-resources');
  }
  const resourceList: unknown[] = Array.isArray(resources) ? resources : [];
  if (resourceList.length > MAX_RESOURCES_PER_FINDING) {
    return rejectedFinding(accountId, 'too-many-resources');
  }

  let usableResources = 0;
  for (const resource of resourceList) {
    const id = isRecord(resource) ? resource.Id : undefined;
    if (typeof id !== 'string' || !id.trim() || id !== id.trim()) continue;
    if (id.length > MAX_RESOURCE_ID_LENGTH)
      return rejectedFinding(accountId, 'invalid-resource-id');
    if (id.startsWith('arn:') && !ARN_PATTERN.test(id)) {
      return rejectedFinding(accountId, 'invalid-resource-arn');
    }
    usableResources += 1;
  }

  if (!scope.accountIds.has(accountId) && !scope.parentScoped) {
    return rejectedFinding(accountId, 'out-of-scope-account', resourceList.length);
  }
  const findingScope: FindingScope = scope.accountIds.has(accountId) ? 'approved' : 'unverified';

  if (usableResources === 0) {
    return {
      status: 'unmapped',
      accountId,
      scope: findingScope,
      resourceCount: resourceList.length,
    };
  }
  return { status: 'counted', accountId, scope: findingScope, resourceCount: resourceList.length };
}

/**
 * Envelope-level classification for the Security Hub findings event shape.
 * Total: anything malformed becomes a rejection with a reason, never an
 * exception, so the worker can account for every message it deletes.
 */
export function classifySecurityHubEnvelope(
  event: unknown,
  scope: IngressScope
): EnvelopeClassification {
  if (!isRecord(event)) return { status: 'rejected', reason: 'invalid-json-object', findings: [] };
  if (event.source !== SECURITY_HUB_SOURCE) {
    return { status: 'rejected', reason: 'unsupported-source', findings: [] };
  }
  if (event['detail-type'] !== SECURITY_HUB_DETAIL_TYPE) {
    return { status: 'rejected', reason: 'unsupported-detail-type', findings: [] };
  }
  if (!isRecord(event.detail))
    return { status: 'rejected', reason: 'invalid-detail', findings: [] };
  const findings = event.detail.findings;
  if (!Array.isArray(findings)) {
    return { status: 'rejected', reason: 'invalid-detail', findings: [] };
  }
  if (findings.length > MAX_FINDINGS_PER_MESSAGE) {
    return { status: 'rejected', reason: 'too-many-findings', findings: [] };
  }
  return {
    status: 'accepted',
    findings: findings.map((finding) => classifyFinding(finding, scope)),
  };
}

export interface DetectionIngressResult {
  messages: number;
  acceptedEnvelopes: number;
  rejectedEnvelopes: number;
  /** Findings that passed validation (counted + unmapped). */
  findings: number;
  rejectedFindings: number;
  unmappedFindings: number;
  /** Counted findings whose account is only reachable through parent OUs. */
  unverifiedFindings: number;
  /** Messages left on the queue for redelivery after an unexpected failure. */
  redelivered: number;
  /** Read-only finding→resource mapping counters (slice 6a-2). */
  mapping: MappingResult;
  /** Targeted re-run enqueue counters (ingress producer side). */
  targeted: TargetedCounters;
  /** Heartbeat graph writes (slice 6a-3); failures are best-effort losses. */
  heartbeat: { writes: number; failures: number };
}

export function emptyHeartbeatCounters(): { writes: number; failures: number } {
  return { writes: 0, failures: 0 };
}

export interface TargetedCounters {
  /** RULE-018 hints whose finding is already in the graph. */
  runnableFindings: number;
  /** Messages sent to the targeted re-run queue. */
  enqueued: number;
  /** Batches with runnable findings skipped because the queue is not configured. */
  withheld: number;
  /** Enqueue attempts that failed (SQS error). */
  sendFailures: number;
}

export function emptyTargetedCounters(): TargetedCounters {
  return { runnableFindings: 0, enqueued: 0, withheld: 0, sendFailures: 0 };
}

export const TARGETED_RERUN_MESSAGE_MAX_FINDINGS = 25;
export const TARGETED_RERUN_MESSAGE_MAX_RESOURCES = 50;
// FIFO queues require a message group. One group keeps ordering beside the
// point but legal; the message caps keep every body far below the SQS limit.
const TARGETED_RERUN_MESSAGE_GROUP = 'targeted-rerun';

/**
 * One bounded message per batch naming the RULE-018 re-run targets. Resource
 * ids ride along for the consumer's future narrowing; today it runs the named
 * rule over the live graph. No timestamps: FIFO content deduplication should
 * collapse an unchanged repeat inside its five-minute window.
 */
export function buildTargetedRerunMessage(runnable: RunnableTarget[]): string {
  const findingIds: string[] = [];
  const resourceIds = new Set<string>();
  for (const target of runnable) {
    if (findingIds.length >= TARGETED_RERUN_MESSAGE_MAX_FINDINGS) break;
    findingIds.push(target.findingId);
    for (const id of target.resourceIds) {
      if (resourceIds.size >= TARGETED_RERUN_MESSAGE_MAX_RESOURCES) break;
      resourceIds.add(id);
    }
  }
  return JSON.stringify({
    source: 'detection-ingress',
    ruleIds: ['RULE-018'],
    findingIds,
    resourceIds: [...resourceIds],
  });
}

export interface DetectionIngressDependencies {
  sqsClient?: SQSClient;
  classify?: typeof classifySecurityHubEnvelope;
  /** Mapping reads; when absent (or NEPTUNE_ENDPOINT unset) mapping is skipped. */
  mappingClient?: MappingQueryClient;
  /** Heartbeat writes; when absent (or the graph-writer env is unset) the heartbeat is skipped. */
  writeGraph?: GraphWriter;
  signal?: AbortSignal;
}

interface BatchTally {
  accepted: number;
  rejected: number;
  findings: number;
  rejectedFindings: number;
  unmapped: number;
  unverified: number;
  deleted: number;
  redelivered: number;
  mapping?: MappingResult;
}

function recordReason(reasons: Map<string, number>, reason: string): void {
  reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
}

function tallyClassification(
  classification: EnvelopeClassification,
  result: DetectionIngressResult,
  batch: BatchTally,
  reasons: Map<string, number>
): void {
  if (classification.status === 'rejected') {
    result.rejectedEnvelopes += 1;
    batch.rejected += 1;
    recordReason(reasons, classification.reason ?? 'unknown');
    return;
  }
  result.acceptedEnvelopes += 1;
  batch.accepted += 1;
  for (const finding of classification.findings) {
    if (finding.status === 'rejected') {
      result.rejectedFindings += 1;
      batch.rejectedFindings += 1;
      recordReason(reasons, finding.reason);
      continue;
    }
    result.findings += 1;
    batch.findings += 1;
    if (finding.status === 'unmapped') {
      result.unmappedFindings += 1;
      batch.unmapped += 1;
    }
    if (finding.scope === 'unverified') {
      result.unverifiedFindings += 1;
      batch.unverified += 1;
    }
  }
}

function parseMessageBody(
  body: string | undefined
): { parsed: true; event: unknown } | { parsed: false } {
  try {
    return { parsed: true, event: JSON.parse(body ?? '') };
  } catch {
    return { parsed: false };
  }
}

export async function runDetectionIngress(
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: DetectionIngressDependencies = {}
): Promise<DetectionIngressResult> {
  const queueUrl = environment.DETECTION_INGRESS_QUEUE_URL?.trim();
  if (!queueUrl) throw new Error('DETECTION_INGRESS_QUEUE_URL is required');
  const scope = detectionIngressScope(environment);
  const classify = dependencies.classify || classifySecurityHubEnvelope;
  const sqsClient =
    dependencies.sqsClient || new SQSClient({ region: environment.AWS_REGION || 'us-east-1' });
  const signal = dependencies.signal;
  const targetedQueueUrl = environment.TARGETED_RERUN_QUEUE_URL?.trim() || undefined;
  if (!targetedQueueUrl) {
    logger.warn(
      'TARGETED_RERUN_QUEUE_URL is not configured; RULE-018 re-run hints are counted but not enqueued'
    );
  }

  const result: DetectionIngressResult = {
    messages: 0,
    acceptedEnvelopes: 0,
    rejectedEnvelopes: 0,
    findings: 0,
    rejectedFindings: 0,
    unmappedFindings: 0,
    unverifiedFindings: 0,
    redelivered: 0,
    mapping: emptyMappingResult(),
    targeted: emptyTargetedCounters(),
    heartbeat: emptyHeartbeatCounters(),
  };
  if (scope.parentScoped) {
    logger.warn(
      'Collection follows organizational units; findings for their member accounts are counted with unverified scope in shadow mode',
      { explicitAccounts: scope.accountIds.size }
    );
  }

  // The mapping client is constructed only when no client was injected and the
  // endpoint is configured; a caller-managed client owns its own connection.
  const constructedMappingClient = dependencies.mappingClient
    ? undefined
    : environment.NEPTUNE_ENDPOINT?.trim()
      ? createMappingClient(environment.NEPTUNE_ENDPOINT, environment.AWS_REGION)
      : undefined;
  const mappingClient: MappingQueryClient | undefined =
    dependencies.mappingClient ?? constructedMappingClient;
  if (!mappingClient) {
    logger.warn('NEPTUNE_ENDPOINT is not configured; finding mapping is disabled for this run');
  }
  if (constructedMappingClient) await constructedMappingClient.connect();

  const writeGraph = dependencies.writeGraph ?? defaultHeartbeatWriter(environment);
  if (!writeGraph) {
    logger.warn(
      'GRAPH_WRITER_URL/GRAPH_WRITER_TOKEN are not configured; the heartbeat is disabled for this run'
    );
  }
  const startedAt = new Date().toISOString();
  let heartbeatWrittenAt = 0;
  let heartbeatEventAt: string | null = null;

  // Best-effort and throttled: the startup write reports "on, no events yet";
  // the first recorded event flushes immediately; after that at most one write
  // per HEARTBEAT_MIN_INTERVAL_MS keeps a storm from becoming a write storm.
  const writeHeartbeat = async (lastEventAt: string | null): Promise<void> => {
    if (!writeGraph) return;
    const nowMs = Date.now();
    if (
      heartbeatWrittenAt !== 0 &&
      nowMs - heartbeatWrittenAt < HEARTBEAT_MIN_INTERVAL_MS &&
      heartbeatEventAt !== null
    ) {
      return;
    }
    try {
      await writeGraph({
        nodes: [
          heartbeatNode(environment, {
            startedAt,
            lastEventAt,
            updatedAt: new Date().toISOString(),
          }),
        ],
        edges: [],
        observedAt: new Date().toISOString(),
      });
      heartbeatWrittenAt = nowMs;
      heartbeatEventAt = lastEventAt;
      result.heartbeat.writes += 1;
    } catch (error) {
      result.heartbeat.failures += 1;
      logger.warn(`Heartbeat write failed; continuing: ${error}`);
    }
  };
  await writeHeartbeat(null);

  try {
    while (!signal?.aborted) {
      const response = await sqsClient.send(
        new ReceiveMessageCommand({
          QueueUrl: queueUrl,
          MaxNumberOfMessages: MAX_MESSAGES,
          WaitTimeSeconds: 20,
        }),
        signal ? { abortSignal: signal } : undefined
      );
      const messages = response.Messages || [];
      if (messages.length === 0) continue;
      result.messages += messages.length;

      const batch: BatchTally = {
        accepted: 0,
        rejected: 0,
        findings: 0,
        rejectedFindings: 0,
        unmapped: 0,
        unverified: 0,
        deleted: 0,
        redelivered: 0,
      };
      const reasons = new Map<string, number>();
      const targets: FindingMappingInput[] = [];
      const batchTargeted = emptyTargetedCounters();

      for (const message of messages) {
        let classification: EnvelopeClassification;
        let rawFindings: unknown[] = [];
        try {
          const body = parseMessageBody(message.Body);
          if (body.parsed) {
            classification = classify(body.event, scope);
            if (classification.status === 'accepted') {
              rawFindings = securityHubFindings(body.event);
            }
          } else {
            classification = { status: 'rejected', reason: 'invalid-json', findings: [] };
          }
        } catch (error) {
          // An invalid body is a rejection the classification returns, so
          // anything thrown here is a defect. Leave the message for redelivery
          // rather than deleting the only evidence of it.
          batch.redelivered += 1;
          result.redelivered += 1;
          logger.error(
            `Detection envelope processing failed; leaving message for redelivery: ${error}`
          );
          continue;
        }

        tallyClassification(classification, result, batch, reasons);

        if (mappingClient && rawFindings.length > 0) {
          classification.findings.forEach((entry, index) => {
            if (entry.status === 'rejected') return;
            const target = extractFindingTarget(rawFindings[index]);
            if (target) targets.push(target);
          });
        }

        if (!message.ReceiptHandle) {
          // Cannot delete or redeliver explicitly; the visibility timeout
          // returns it to the queue.
          batch.redelivered += 1;
          result.redelivered += 1;
          logger.warn('Detection ingress message is missing its receipt handle');
          continue;
        }
        // Deletion precedes mapping: classified messages are done with, and a
        // mapping failure must never hold them for redelivery.
        await sqsClient.send(
          new DeleteMessageCommand({ QueueUrl: queueUrl, ReceiptHandle: message.ReceiptHandle })
        );
        batch.deleted += 1;
      }

      if (mappingClient && targets.length > 0) {
        const outcome = await mapSecurityHubFindings(targets, mappingClient);
        batch.mapping = outcome.counters;
        addMappingResult(result.mapping, outcome.counters);
        batchTargeted.runnableFindings = outcome.runnable.length;
        result.targeted.runnableFindings += outcome.runnable.length;

        if (outcome.runnable.length > 0) {
          if (!targetedQueueUrl) {
            batchTargeted.withheld += 1;
            result.targeted.withheld += 1;
          } else {
            try {
              await sqsClient.send(
                new SendMessageCommand({
                  QueueUrl: targetedQueueUrl,
                  MessageGroupId: TARGETED_RERUN_MESSAGE_GROUP,
                  MessageBody: buildTargetedRerunMessage(outcome.runnable),
                })
              );
              batchTargeted.enqueued += 1;
              result.targeted.enqueued += 1;
            } catch (error) {
              batchTargeted.sendFailures += 1;
              result.targeted.sendFailures += 1;
              logger.error(`Targeted re-run enqueue failed: ${error}`);
            }
          }
        }
      }

      await writeHeartbeat(new Date().toISOString());

      logger.info('Detection ingress shadow batch', {
        received: messages.length,
        deleted: batch.deleted,
        acceptedEnvelopes: batch.accepted,
        rejectedEnvelopes: batch.rejected,
        findings: batch.findings,
        rejectedFindings: batch.rejectedFindings,
        unmappedFindings: batch.unmapped,
        unverifiedFindings: batch.unverified,
        redelivered: batch.redelivered,
        ...(batch.mapping ? { mapping: batch.mapping } : {}),
        ...(batchTargeted.runnableFindings > 0 ? { targeted: batchTargeted } : {}),
        ...(reasons.size > 0 ? { reasons: Object.fromEntries(reasons) } : {}),
      });
    }
  } finally {
    // Safe when the connection never opened; a no-op close otherwise.
    if (constructedMappingClient) await constructedMappingClient.close();
  }

  logger.info('Detection ingress shadow totals', { ...result });
  return result;
}
