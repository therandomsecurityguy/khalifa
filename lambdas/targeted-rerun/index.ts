import { DeleteMessageCommand, ReceiveMessageCommand, SQSClient } from '@aws-sdk/client-sqs';
import { getRuleById, RiskRuleRunner } from '@khalifa/risk-engine';
import { Logger } from '../shared/types';

// Targeted re-run consumer (Phase 6 ingress, design §3.2 "targeted
// evaluation"): the detection-ingress worker enqueues RULE-018 hints whose
// graph state already holds the finding, and this worker drains that queue by
// running exactly the named rules — single-rule runs over the live graph with
// the same run context the scheduled run uses — so a finding whose event
// arrives between collection and the next scheduled rule run is evaluated
// within minutes instead of hours. Every run is an idempotent issue upsert and
// the scheduled rule run remains the floor.
//
// Failure behavior: malformed messages are counted and deleted (redelivery
// cannot improve them); messages whose rules ran are deleted; messages inside
// the minimum interval are LEFT for redelivery rather than dropped — unlike
// the recompute worker's single global evaluation, each message names distinct
// findings and the scheduled floor is hours away. A failed or errored run
// leaves its messages for redelivery and the queue's DLQ. Messages naming no
// known, enabled rule are deleted as no-ops (their configuration wins).
const logger = new Logger('targeted-rerun');

export const MAX_MESSAGES = 10;
export const DEFAULT_TARGETED_RERUN_MIN_INTERVAL_SECONDS = 300;
export const TARGETED_RERUN_MAX_RULES = 10;
export const TARGETED_RERUN_MAX_FINDINGS = 25;
export const TARGETED_RERUN_MAX_RESOURCES = 50;
const MAX_MESSAGE_BYTES = 64 * 1024;
const MAX_ID_LENGTH = 2048;
const RULE_ID_PATTERN = /^RULE-\d{3}$/;
const MESSAGE_SOURCE = 'detection-ingress';

export function targetedRerunMinIntervalSeconds(
  environment: NodeJS.ProcessEnv,
  name = 'TARGETED_RERUN_MIN_INTERVAL_SECONDS'
): number {
  const raw = environment[name] ?? String(DEFAULT_TARGETED_RERUN_MIN_INTERVAL_SECONDS);
  const parsed = /^\d+$/.test(String(raw).trim()) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 86_400) {
    throw new Error(`${name} must be an integer between 0 and 86400`);
  }
  return parsed;
}

export type ParsedTargetedMessage =
  { status: 'valid'; ruleIds: string[] } | { status: 'rejected'; reason: string };

function rejected(reason: string): ParsedTargetedMessage {
  return { status: 'rejected', reason };
}

function validIdArray(value: unknown, maximum: number): value is string[] {
  if (!Array.isArray(value) || value.length > maximum) return false;
  return value.every(
    (entry) => typeof entry === 'string' && entry.length > 0 && entry.length <= MAX_ID_LENGTH
  );
}

/**
 * Total validation of the ingress producer's message. Structural problems are
 * rejections with a reason — the classifier never throws — so the worker can
 * account for every message it deletes.
 */
export function parseTargetedMessage(body: string | undefined): ParsedTargetedMessage {
  if (!body || Buffer.byteLength(body, 'utf8') > MAX_MESSAGE_BYTES) {
    return rejected('invalid-body');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return rejected('invalid-json');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return rejected('invalid-message');
  }
  const record = parsed as Record<string, unknown>;
  if (record.source !== MESSAGE_SOURCE) return rejected('unsupported-source');
  const ruleIds = record.ruleIds;
  if (
    !Array.isArray(ruleIds) ||
    ruleIds.length === 0 ||
    ruleIds.length > TARGETED_RERUN_MAX_RULES
  ) {
    return rejected('invalid-rule-ids');
  }
  const ids = new Set<string>();
  for (const id of ruleIds) {
    if (typeof id !== 'string' || !RULE_ID_PATTERN.test(id)) return rejected('invalid-rule-ids');
    ids.add(id);
  }
  if (!validIdArray(record.findingIds, TARGETED_RERUN_MAX_FINDINGS)) {
    return rejected('invalid-finding-ids');
  }
  if (!validIdArray(record.resourceIds, TARGETED_RERUN_MAX_RESOURCES)) {
    return rejected('invalid-resource-ids');
  }
  return { status: 'valid', ruleIds: [...ids] };
}

/** The parts of a rule execution this consumer accounts for. */
export interface RuleRunSummary {
  ruleId: string;
  issuesCreated: number;
  issuesResolved: number;
  errors?: string[];
}

export interface TargetedRuleRunner {
  initialize(): Promise<void>;
  runRules(ruleIds: string[]): Promise<RuleRunSummary[]>;
  shutdown(): Promise<void>;
}

export interface TargetedRerunDependencies {
  sqsClient?: SQSClient;
  createRunner?: (endpoint: string) => TargetedRuleRunner;
  now?: () => Date;
  signal?: AbortSignal;
}

export interface TargetedRerunResult {
  messages: number;
  rejected: number;
  /** Valid messages with no known, enabled rule; deleted without a run. */
  noop: number;
  /** Valid messages deleted after their rules ran. */
  triggered: number;
  /** Messages left because a run happened inside the minimum interval. */
  skipped: number;
  /** Messages left after a failed run, or holding no receipt handle. */
  redelivered: number;
  runs: number;
  rulesRun: number;
  issuesCreated: number;
  issuesResolved: number;
  unknownRules: number;
  disabledRules: number;
}

function emptyResult(): TargetedRerunResult {
  return {
    messages: 0,
    rejected: 0,
    noop: 0,
    triggered: 0,
    skipped: 0,
    redelivered: 0,
    runs: 0,
    rulesRun: 0,
    issuesCreated: 0,
    issuesResolved: 0,
    unknownRules: 0,
    disabledRules: 0,
  };
}

interface HeldMessage {
  receiptHandle?: string;
  ruleIds: string[];
}

export async function runTargetedRerun(
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: TargetedRerunDependencies = {}
): Promise<TargetedRerunResult> {
  const queueUrl = environment.TARGETED_RERUN_QUEUE_URL?.trim();
  if (!queueUrl) throw new Error('TARGETED_RERUN_QUEUE_URL is required');
  const endpoint = environment.NEPTUNE_ENDPOINT?.trim();
  if (!endpoint) throw new Error('NEPTUNE_ENDPOINT is required');
  const minIntervalMs = targetedRerunMinIntervalSeconds(environment) * 1000;
  const sqsClient =
    dependencies.sqsClient || new SQSClient({ region: environment.AWS_REGION || 'us-east-1' });
  const createRunner =
    dependencies.createRunner || ((value: string): TargetedRuleRunner => new RiskRuleRunner(value));
  const now = dependencies.now || (() => new Date());
  const signal = dependencies.signal;

  const result = emptyResult();
  const runner = createRunner(endpoint);
  await runner.initialize();
  let lastRunAt: number | undefined;

  const deleteMessage = async (receiptHandle: string | undefined): Promise<boolean> => {
    if (!receiptHandle) return false;
    await sqsClient.send(
      new DeleteMessageCommand({ QueueUrl: queueUrl, ReceiptHandle: receiptHandle })
    );
    return true;
  };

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

      const batch = emptyResult();
      const reasons = new Map<string, number>();
      const runnableIds = new Set<string>();
      const held: HeldMessage[] = [];

      for (const message of messages) {
        const parsed = parseTargetedMessage(message.Body);
        if (parsed.status === 'rejected') {
          batch.rejected += 1;
          reasons.set(parsed.reason, (reasons.get(parsed.reason) ?? 0) + 1);
          if (!(await deleteMessage(message.ReceiptHandle))) {
            batch.redelivered += 1;
            logger.warn('Targeted re-run message rejected but has no receipt handle');
          }
          continue;
        }

        const runnableRuleIds = parsed.ruleIds.filter((id) => {
          const rule = getRuleById(id);
          if (!rule) {
            batch.unknownRules += 1;
            return false;
          }
          if (!rule.enabled) {
            batch.disabledRules += 1;
            return false;
          }
          return true;
        });

        if (runnableRuleIds.length === 0) {
          batch.noop += 1;
          if (!(await deleteMessage(message.ReceiptHandle))) {
            batch.redelivered += 1;
            logger.warn('Targeted re-run no-op message has no receipt handle');
          }
          continue;
        }
        runnableRuleIds.forEach((id) => runnableIds.add(id));
        held.push({ receiptHandle: message.ReceiptHandle, ruleIds: runnableRuleIds });
      }

      let ran = false;
      if (runnableIds.size > 0) {
        const nowMs = now().getTime();
        if (lastRunAt !== undefined && nowMs - lastRunAt < minIntervalMs) {
          batch.skipped += held.length;
          logger.info('Targeted re-run inside the minimum interval; messages stay for redelivery', {
            nextAllowedInSeconds: Math.ceil((minIntervalMs - (nowMs - lastRunAt)) / 1000),
            messages: held.length,
          });
        } else {
          try {
            const results = await runner.runRules([...runnableIds]);
            const errors = results.flatMap((execution) =>
              (execution.errors ?? []).map((error) => `${execution.ruleId}: ${error}`)
            );
            if (errors.length > 0) {
              throw new Error(`Targeted rule run failed: ${errors.join('; ')}`);
            }
            lastRunAt = nowMs;
            ran = true;
            batch.runs += 1;
            batch.rulesRun += results.length;
            for (const execution of results) {
              batch.issuesCreated += execution.issuesCreated;
              batch.issuesResolved += execution.issuesResolved;
            }
            logger.info('Targeted rule re-run complete', {
              ruleIds: [...runnableIds],
              issuesCreated: batch.issuesCreated,
              issuesResolved: batch.issuesResolved,
            });
          } catch (error) {
            batch.redelivered += held.length;
            logger.error(`Targeted rule re-run failed; leaving messages for redelivery: ${error}`);
          }
        }
      }

      if (ran) {
        for (const entry of held) {
          if (await deleteMessage(entry.receiptHandle)) {
            batch.triggered += 1;
          } else {
            batch.redelivered += 1;
            logger.warn('Targeted re-run message has no receipt handle');
          }
        }
      }

      // Cumulative totals.
      result.rejected += batch.rejected;
      result.noop += batch.noop;
      result.triggered += batch.triggered;
      result.skipped += batch.skipped;
      result.redelivered += batch.redelivered;
      result.runs += batch.runs;
      result.rulesRun += batch.rulesRun;
      result.issuesCreated += batch.issuesCreated;
      result.issuesResolved += batch.issuesResolved;
      result.unknownRules += batch.unknownRules;
      result.disabledRules += batch.disabledRules;

      logger.info('Targeted re-run batch', {
        received: messages.length,
        rejected: batch.rejected,
        noop: batch.noop,
        triggered: batch.triggered,
        skipped: batch.skipped,
        redelivered: batch.redelivered,
        runs: batch.runs,
        rulesRun: batch.rulesRun,
        issuesCreated: batch.issuesCreated,
        issuesResolved: batch.issuesResolved,
        unknownRules: batch.unknownRules,
        disabledRules: batch.disabledRules,
        ...(reasons.size > 0 ? { reasons: Object.fromEntries(reasons) } : {}),
      });
    }
  } finally {
    await runner.shutdown();
  }

  logger.info('Targeted re-run worker stopped', { ...result });
  return result;
}
