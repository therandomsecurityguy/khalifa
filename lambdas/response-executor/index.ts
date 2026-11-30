import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, ScanCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import { NeptuneRuntimeClient } from '@khalifa/risk-engine';
import { gremlinLiteral } from '../shared/gremlin';
import { Logger } from '../shared/types';

// Response executor, verify mode (Phase 6 slice 6b-2b): the first stage of the
// defend loop's only mutating worker. It consumes approved
// `deactivate-iam-access-key` proposals and records a **graph-based** pre-check
// verdict — the key exists, is still Active, its owning user is present, and it
// is not the user's last Active key unless the proposal opts in. Nothing here
// mutates anything anywhere: there is no AWS write path in this slice at all
// (no member-role assumption, no iam:*, no SNS); execution ships separately in
// the reviewed 6b-2c slice, behind its kill switch, and always re-checks
// freshness live before acting.
//
// Verdicts are written once per proposal (`attribute_not_exists(verifiedAt)`)
// with `verifiedAt` + `verification` and are advisory: the UI shows them, and
// execution (6b-2c) never trusts them. A failed graph read writes nothing and
// is retried on the next poll.
const logger = new Logger('response-executor');

export const DEACTIVATE_ACCESS_KEY_ACTION = 'deactivate-iam-access-key';
export const DEFAULT_POLL_SECONDS = 30;
const MAX_PROPOSALS_PER_POLL = 10;
const SCAN_LIMIT = 200;
const MAX_REASONS = 10;
const MAX_REASON_LENGTH = 300;

export interface VerificationOutcome {
  // ready = all graph pre-checks pass; blocked = at least one reason below.
  outcome: 'ready' | 'blocked';
  reasons: string[];
  source: 'graph';
  checkedAt: string;
}

export interface VerifiableProposal {
  id: string;
  action: string;
  status: string;
  expiresAt: string;
  target: { accountId: string; resourceArn: string; params: Record<string, string> };
  verifiedAt?: string;
}

export interface AccessKeyTarget {
  accountId: string;
  userName: string;
  accessKeyId: string;
}

export interface ResponseExecutorResult {
  polls: number;
  candidates: number;
  verified: number;
  ready: number;
  blocked: number;
  skipped: number;
  failures: number;
}

export interface ResponseExecutorDependencies {
  docClient?: Pick<DynamoDBDocumentClient, 'send'>;
  query?: (gremlin: string) => Promise<unknown[]>;
  now?: () => Date;
  sleep?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
  signal?: AbortSignal;
}

function emptyResult(): ResponseExecutorResult {
  return { polls: 0, candidates: 0, verified: 0, ready: 0, blocked: 0, skipped: 0, failures: 0 };
}

function positiveInteger(value: string | undefined, fallback: number, maximum: number): number {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maximum) {
    throw new Error(`RESPONSE_EXECUTOR_POLL_SECONDS must be an integer between 1 and ${maximum}`);
  }
  return parsed;
}

/**
 * The collector writes access keys as
 * `arn:aws:iam::<account>:user/<userName>/access-key/<AccessKeyId>`; the user
 * name may itself contain slashes (IAM paths), so everything between `user/`
 * and the final `/access-key/` is the name.
 */
export function parseAccessKeyArn(arn: string): AccessKeyTarget | undefined {
  const match = /^arn:aws[\w-]*:iam::(\d{12}):user\/(.+)\/access-key\/([A-Za-z0-9]{16,128})$/.exec(
    arn.trim()
  );
  if (!match) return undefined;
  return { accountId: match[1], userName: match[2], accessKeyId: match[3] };
}

function readCount(rows: unknown[]): number {
  const count = Number(rows[0]);
  if (rows.length !== 1 || !Number.isSafeInteger(count) || count < 0) {
    throw new Error('Verification query returned an invalid count');
  }
  return count;
}

function readSingle(rows: unknown[], what: string): string | undefined {
  if (rows.length === 0) return undefined;
  if (rows.length > 1) throw new Error(`Verification query returned multiple ${what} values`);
  const value = rows[0];
  return value === undefined || value === null ? undefined : String(value);
}

/**
 * Graph-based pre-checks for one proposal. Pure over the query function so the
 * verdict matrix is testable without Neptune. Throws only on query failures —
 * the caller retries those; every policy failure is a `blocked` reason.
 */
export async function verifyAccessKeyProposal(
  proposal: VerifiableProposal,
  query: (gremlin: string) => Promise<unknown[]>,
  now: Date = new Date()
): Promise<VerificationOutcome> {
  const reasons: string[] = [];
  const verdict = (): VerificationOutcome => ({
    outcome: reasons.length === 0 ? 'ready' : 'blocked',
    reasons: reasons.slice(0, MAX_REASONS).map((reason) => reason.slice(0, MAX_REASON_LENGTH)),
    source: 'graph',
    checkedAt: now.toISOString(),
  });

  const target = parseAccessKeyArn(proposal.target.resourceArn);
  if (!target) {
    reasons.push('target.resourceArn is not an IAM access-key ARN');
    return verdict();
  }
  if (proposal.target.accountId && proposal.target.accountId !== target.accountId) {
    reasons.push('target.accountId does not match the key ARN');
  }

  const keyLiteral = gremlinLiteral(proposal.target.resourceArn);
  const keyStatus = readSingle(
    await query(`g.V().hasId(${keyLiteral}).hasLabel('AccessKey').values('status')`),
    'key status'
  );
  if (keyStatus === undefined) {
    reasons.push('key is not in the graph (not collected, or already deleted)');
    return verdict();
  }
  if (keyStatus !== 'Active') {
    reasons.push(`key status is ${keyStatus}, not Active`);
  }

  const userArn = readSingle(
    await query(`g.V().hasId(${keyLiteral}).hasLabel('AccessKey').values('user_arn')`),
    'user_arn'
  );
  if (!userArn) {
    reasons.push('key has no recorded owning user');
    return verdict();
  }

  const userExists =
    readCount(await query(`g.V().hasId(${gremlinLiteral(userArn)}).hasLabel('IamUser').count()`)) >
    0;
  if (!userExists) {
    reasons.push('owning user is not in the graph');
    return verdict();
  }

  if (keyStatus === 'Active') {
    const activeKeys = readCount(
      await query(
        `g.V().hasId(${gremlinLiteral(userArn)}).out('HAS_ACCESS_KEY').has('status', 'Active').count()`
      )
    );
    const allowed = proposal.target.params.allowLastActiveKey === 'true';
    if (activeKeys <= 1 && !allowed) {
      reasons.push(
        "key is the user's only Active key (set target.params.allowLastActiveKey to 'true' to override)"
      );
    }
  }

  return verdict();
}

function mapCandidate(item: Record<string, unknown>): VerifiableProposal | undefined {
  const id = typeof item.id === 'string' ? item.id : undefined;
  if (!id) return undefined;
  const targetRaw =
    item.target && typeof item.target === 'object' && !Array.isArray(item.target)
      ? (item.target as Record<string, unknown>)
      : {};
  const params: Record<string, string> = {};
  if (
    targetRaw.params &&
    typeof targetRaw.params === 'object' &&
    !Array.isArray(targetRaw.params)
  ) {
    for (const [key, value] of Object.entries(targetRaw.params as Record<string, unknown>)) {
      if (typeof value === 'string') params[key] = value;
    }
  }
  return {
    id,
    action: typeof item.action === 'string' ? item.action : '',
    status: typeof item.status === 'string' ? item.status : '',
    expiresAt: typeof item.expiresAt === 'string' ? item.expiresAt : '',
    verifiedAt: typeof item.verifiedAt === 'string' ? item.verifiedAt : undefined,
    target: {
      accountId: typeof targetRaw.accountId === 'string' ? targetRaw.accountId : '',
      resourceArn: typeof targetRaw.resourceArn === 'string' ? targetRaw.resourceArn : '',
      params,
    },
  };
}

function isConditionalFailure(error: unknown): boolean {
  return error instanceof Error && error.name === 'ConditionalCheckFailedException';
}

function defaultSleep(milliseconds: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, milliseconds);
    signal?.addEventListener('abort', done, { once: true });
  });
}

export async function runResponseExecutor(
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: ResponseExecutorDependencies = {}
): Promise<ResponseExecutorResult> {
  const result = emptyResult();
  const mode = environment.RESPONSE_EXECUTOR_MODE?.trim() || 'verify';
  if (mode === 'off') return result;
  if (mode !== 'verify') {
    throw new Error(
      `RESPONSE_EXECUTOR_MODE must be 'off' or 'verify' (got: ${mode}); execution ships in the reviewed 6b-2c slice`
    );
  }
  const table = environment.RESPONSE_PROPOSALS_TABLE?.trim();
  if (!table) throw new Error('RESPONSE_PROPOSALS_TABLE is required');
  const endpoint = environment.NEPTUNE_ENDPOINT?.trim();
  if (!endpoint) throw new Error('NEPTUNE_ENDPOINT is required');
  const pollSeconds = positiveInteger(
    environment.RESPONSE_EXECUTOR_POLL_SECONDS,
    DEFAULT_POLL_SECONDS,
    3_600
  );
  const docClient =
    dependencies.docClient ||
    DynamoDBDocumentClient.from(
      new DynamoDBClient({ region: environment.AWS_REGION || 'us-east-1' })
    );
  const now = dependencies.now || (() => new Date());
  const sleep = dependencies.sleep || defaultSleep;
  const signal = dependencies.signal;

  const neptuneClient = dependencies.query
    ? undefined
    : new NeptuneRuntimeClient({ endpoint, region: environment.AWS_REGION });
  const query = dependencies.query || ((gremlin: string) => neptuneClient!.executeQuery(gremlin));
  if (neptuneClient) await neptuneClient.connect();

  try {
    while (!signal?.aborted) {
      result.polls += 1;
      let items: Record<string, unknown>[] = [];
      try {
        const response = await docClient.send(
          new ScanCommand({
            TableName: table,
            Limit: SCAN_LIMIT,
            FilterExpression: '#status = :approved AND #action = :action',
            ExpressionAttributeNames: { '#status': 'status', '#action': 'action' },
            ExpressionAttributeValues: {
              ':approved': 'approved',
              ':action': DEACTIVATE_ACCESS_KEY_ACTION,
            },
          })
        );
        items = (response.Items || []) as Record<string, unknown>[];
      } catch (error) {
        result.failures += 1;
        logger.error(`Proposal scan failed; retrying next poll: ${error}`);
        await sleep(pollSeconds * 1_000, signal);
        continue;
      }

      const nowMs = now().getTime();
      const due = items
        .map(mapCandidate)
        .filter((proposal): proposal is VerifiableProposal =>
          Boolean(
            proposal &&
            proposal.status === 'approved' &&
            proposal.action === DEACTIVATE_ACCESS_KEY_ACTION &&
            !proposal.verifiedAt &&
            Number.isFinite(Date.parse(proposal.expiresAt)) &&
            Date.parse(proposal.expiresAt) > nowMs
          )
        )
        .slice(0, MAX_PROPOSALS_PER_POLL);
      result.candidates += due.length;

      for (const proposal of due) {
        let outcome: VerificationOutcome;
        try {
          outcome = await verifyAccessKeyProposal(proposal, query, new Date(nowMs));
        } catch (error) {
          result.failures += 1;
          logger.error(
            `Verification failed for proposal ${proposal.id}; retrying next poll: ${error}`
          );
          continue;
        }
        try {
          await docClient.send(
            new UpdateCommand({
              TableName: table,
              Key: { id: proposal.id },
              UpdateExpression: 'SET verifiedAt = :at, verification = :verification',
              ConditionExpression: 'attribute_not_exists(verifiedAt)',
              ExpressionAttributeValues: {
                ':at': outcome.checkedAt,
                ':verification': outcome,
              },
            })
          );
          result.verified += 1;
          if (outcome.outcome === 'ready') result.ready += 1;
          else result.blocked += 1;
          logger.info('Proposal verified', {
            proposalId: proposal.id,
            outcome: outcome.outcome,
            reasons: outcome.reasons,
          });
        } catch (error) {
          if (isConditionalFailure(error)) {
            result.skipped += 1;
            continue;
          }
          result.failures += 1;
          logger.error(`Verification write failed for proposal ${proposal.id}: ${error}`);
        }
      }

      if (due.length > 0) {
        logger.info('Response executor poll', {
          poll: result.polls,
          verified: result.verified,
          ready: result.ready,
          blocked: result.blocked,
          failures: result.failures,
        });
      }
      await sleep(pollSeconds * 1_000, signal);
    }
  } finally {
    if (neptuneClient) await neptuneClient.close();
  }

  logger.info('Response executor stopped', { ...result });
  return result;
}
