import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, ScanCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import { GetCallerIdentityCommand, AssumeRoleCommand, STSClient } from '@aws-sdk/client-sts';
import {
  GetAccessKeyLastUsedCommand,
  IAMClient,
  ListAccessKeysCommand,
  UpdateAccessKeyCommand,
} from '@aws-sdk/client-iam';
import { PublishCommand, SNSClient } from '@aws-sdk/client-sns';
import { NeptuneRuntimeClient } from '@khalifa/risk-engine';
import { gremlinLiteral } from '../shared/gremlin';
import { Logger } from '../shared/types';

// Response executor (Phase 6). Verify mode (6b-2b) records graph pre-checks;
// execution mode (6b-2c, docs/phase6-action-deactivate-iam-access-key.md) is
// the defend loop's only mutating worker, and it exists for exactly one call:
// `iam:UpdateAccessKey(Status=Inactive)` on the single key an approved,
// unexpired proposal names. Everything else in the flow is read-only or a
// bookkeeping write to the proposal row.
//
// The reviewed guarantees implemented here: a proposal is claimed exactly once
// (conditional write) before anything is attempted; the member role is assumed
// with a dedicated ExternalId and the assumed identity must match the target
// account or the attempt fails closed; freshness is re-checked **live** (never
// from the graph or an earlier verification); caps bound executions per
// account and globally per trailing 24 h; every terminal outcome is alerted —
// including the ambiguous "mutation acknowledged, verification unreadable"
// case, which is never rounded to a clean success.
const logger = new Logger('response-executor');

export const DEACTIVATE_ACCESS_KEY_ACTION = 'deactivate-iam-access-key';
export const DEFAULT_POLL_SECONDS = 30;
export const MAX_PER_ACCOUNT_PER_DAY = 5;
export const MAX_GLOBAL_PER_DAY = 20;
const EXECUTION_WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_PROPOSALS_PER_POLL = 10;
const SCAN_PAGE_SIZE = 200;
const MAX_SCAN_PAGES = 5;
const MAX_REASONS = 10;
const MAX_REASON_LENGTH = 300;
const ALERT_ATTEMPTS = 3;

export interface VerificationOutcome {
  // ready = all pre-checks pass; blocked = at least one reason below.
  outcome: 'ready' | 'blocked';
  reasons: string[];
  source: 'graph' | 'live';
  checkedAt: string;
}

export interface VerifiableProposal {
  id: string;
  action: string;
  status: string;
  expiresAt: string;
  target: { accountId: string; resourceArn: string; params: Record<string, string> };
  verifiedAt?: string;
  executedAt?: string;
}

export interface AccessKeyTarget {
  accountId: string;
  userName: string;
  accessKeyId: string;
}

export interface LiveAccessKey {
  accessKeyId: string;
  status: string;
}

export interface LiveKeyUsage {
  userName?: string;
  lastUsedAt?: string;
  serviceName?: string;
  region?: string;
}

// The exact member-account surface the executor uses; the default wraps the
// SDK client, tests script it.
export interface LiveIamClient {
  listAccessKeys(userName: string): Promise<LiveAccessKey[]>;
  getAccessKeyLastUsed(accessKeyId: string): Promise<LiveKeyUsage>;
  updateAccessKeyInactive(userName: string, accessKeyId: string): Promise<void>;
}

export interface AssumedAccount {
  accountId: string;
  iam: LiveIamClient;
}

export interface ExecutionAlert {
  proposalId: string;
  accountId: string;
  resourceArn: string;
  outcome: 'succeeded' | 'failed' | 'executed-unverified';
  reason: string;
  at: string;
}

export interface ResponseExecutorResult {
  polls: number;
  candidates: number;
  verified: number;
  ready: number;
  blocked: number;
  skipped: number;
  failures: number;
  executions: number;
  succeeded: number;
  failed: number;
  capSkipped: number;
  alertFailures: number;
}

export interface ResponseExecutorDependencies {
  docClient?: Pick<DynamoDBDocumentClient, 'send'>;
  query?: (gremlin: string) => Promise<unknown[]>;
  assumeRole?: (target: AccessKeyTarget) => Promise<AssumedAccount>;
  alert?: (event: ExecutionAlert) => Promise<void>;
  now?: () => Date;
  sleep?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
  signal?: AbortSignal;
}

function emptyResult(): ResponseExecutorResult {
  return {
    polls: 0,
    candidates: 0,
    verified: 0,
    ready: 0,
    blocked: 0,
    skipped: 0,
    failures: 0,
    executions: 0,
    succeeded: 0,
    failed: 0,
    capSkipped: 0,
    alertFailures: 0,
  };
}

function boundedReasons(reasons: string[]): string[] {
  return reasons.slice(0, MAX_REASONS).map((reason) => reason.slice(0, MAX_REASON_LENGTH));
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
 * Graph-based pre-checks (used by verify mode only when the member-role
 * configuration is absent). Pure over the query function so the verdict matrix
 * is testable without Neptune. Throws only on query failures — the caller
 * retries those; every policy failure is a `blocked` reason.
 */
export async function verifyAccessKeyProposal(
  proposal: VerifiableProposal,
  query: (gremlin: string) => Promise<unknown[]>,
  now: Date = new Date()
): Promise<VerificationOutcome> {
  const reasons: string[] = [];
  const verdict = (): VerificationOutcome => ({
    outcome: reasons.length === 0 ? 'ready' : 'blocked',
    reasons: boundedReasons(reasons),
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

export interface LiveCheckSnapshot {
  statusBefore?: string;
  lastUsedAt?: string;
  lastUsedService?: string;
  lastUsedRegion?: string;
}

export interface LiveCheckResult {
  outcome: 'ready' | 'blocked';
  reasons: string[];
  snapshot: LiveCheckSnapshot;
}

/**
 * The live freshness check from the design note §3 step 3, run against the
 * assumed account: the key exists and is Active on the named user's account,
 * the key id is tied to the same user, and the last-active-key guard holds.
 * Policy failures are `blocked`; only API failures throw.
 */
export async function liveChecks(
  iam: LiveIamClient,
  target: AccessKeyTarget,
  params: Record<string, string>
): Promise<LiveCheckResult> {
  const reasons: string[] = [];
  const snapshot: LiveCheckSnapshot = {};

  const keys = await iam.listAccessKeys(target.userName);
  const key = keys.find((entry) => entry.accessKeyId === target.accessKeyId);
  if (!key) {
    reasons.push(`key does not exist for user ${target.userName}`);
    return { outcome: 'blocked', reasons: boundedReasons(reasons), snapshot };
  }
  if (key.status !== 'Active') {
    reasons.push(`key status is ${key.status}, not Active`);
  }
  snapshot.statusBefore = key.status;

  const usage = await iam.getAccessKeyLastUsed(target.accessKeyId);
  if (usage.userName !== undefined && usage.userName !== target.userName) {
    reasons.push(`key belongs to ${usage.userName}, not ${target.userName}`);
  }
  if (usage.lastUsedAt) snapshot.lastUsedAt = usage.lastUsedAt;
  if (usage.serviceName) snapshot.lastUsedService = usage.serviceName;
  if (usage.region) snapshot.lastUsedRegion = usage.region;

  const activeKeys = keys.filter((entry) => entry.status === 'Active').length;
  const allowed = params.allowLastActiveKey === 'true';
  if (key.status === 'Active' && activeKeys <= 1 && !allowed) {
    reasons.push(
      "key is the user's only Active key (set target.params.allowLastActiveKey to 'true' to override)"
    );
  }

  return {
    outcome: reasons.length === 0 ? 'ready' : 'blocked',
    reasons: boundedReasons(reasons),
    snapshot,
  };
}

export interface ExecutionOutcome {
  finalStatus: 'succeeded' | 'failed';
  alertOutcome: ExecutionAlert['outcome'];
  alertReason: string;
  result: Record<string, unknown>;
  rollbackNote: string;
}

/**
 * One execution attempt against the exact key, after the claim. Every path
 * returns an outcome to record; nothing here throws policy-wise, and only the
 * final statuses are returned — intermediate states never leak into rows.
 */
export async function executeAccessKeyDeactivation(
  iam: LiveIamClient,
  target: AccessKeyTarget,
  params: Record<string, string>,
  now: Date
): Promise<ExecutionOutcome> {
  const base = {
    accountId: target.accountId,
    resourceArn: `arn:aws:iam::${target.accountId}:user/${target.userName}/access-key/${target.accessKeyId}`,
    userName: target.userName,
    accessKeyId: target.accessKeyId,
    finishedAt: now.toISOString(),
  };
  const fail = (reason: string, extra: Record<string, unknown> = {}): ExecutionOutcome => ({
    finalStatus: 'failed',
    alertOutcome: 'failed',
    alertReason: reason,
    result: { ...base, ...extra, reason },
    rollbackNote: '',
  });

  let check: LiveCheckResult;
  try {
    check = await liveChecks(iam, target, params);
  } catch (error) {
    return fail(
      `freshness check failed: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  if (check.outcome === 'blocked') {
    return fail(check.reasons[0] ?? 'freshness check blocked', {
      ...check.snapshot,
      statusAfter: check.snapshot.statusBefore,
      verified: false,
      reasons: check.reasons,
    });
  }

  try {
    await iam.updateAccessKeyInactive(target.userName, target.accessKeyId);
  } catch (error) {
    return fail(`mutation call failed: ${error instanceof Error ? error.message : String(error)}`, {
      ...check.snapshot,
      verified: false,
    });
  }

  try {
    const after = (await iam.listAccessKeys(target.userName)).find(
      (entry) => entry.accessKeyId === target.accessKeyId
    );
    if (!after) {
      return fail('key no longer exists after the mutation', {
        ...check.snapshot,
        statusAfter: 'missing',
        verified: false,
      });
    }
    if (after.status !== 'Inactive') {
      return fail('mutation did not take effect', {
        ...check.snapshot,
        statusAfter: after.status,
        verified: false,
      });
    }
    return {
      finalStatus: 'succeeded',
      alertOutcome: 'succeeded',
      alertReason: 'key deactivated and post-verified',
      result: { ...base, ...check.snapshot, statusAfter: 'Inactive', verified: true },
      rollbackNote: `Re-activate with iam:UpdateAccessKey Status=Active; previous status was Active as verified at ${now.toISOString()}.`,
    };
  } catch (error) {
    // The mutation was acknowledged by IAM; the verification read was not.
    // Calling this failed would be dishonest — it is succeeded-unverified and
    // alerted distinctly.
    return {
      finalStatus: 'succeeded',
      alertOutcome: 'executed-unverified',
      alertReason: `post-verification read failed: ${error instanceof Error ? error.message : String(error)}`,
      result: {
        ...base,
        ...check.snapshot,
        statusAfter: 'unknown',
        verified: 'unavailable',
      },
      rollbackNote: `Re-activate with iam:UpdateAccessKey Status=Active if needed; status before execution was verified Active at ${now.toISOString()}.`,
    };
  }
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
    executedAt: typeof item.executedAt === 'string' ? item.executedAt : undefined,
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

function sdkIamClient(
  credentials: { accessKeyId: string; secretAccessKey: string; sessionToken: string },
  region: string | undefined
): LiveIamClient {
  const client = new IAMClient({ region: region || 'us-east-1', credentials });
  return {
    async listAccessKeys(userName) {
      const response = await client.send(new ListAccessKeysCommand({ UserName: userName }));
      return (response.AccessKeyMetadata ?? [])
        .filter((key) => key.AccessKeyId)
        .map((key) => ({ accessKeyId: key.AccessKeyId as string, status: key.Status ?? '' }));
    },
    async getAccessKeyLastUsed(accessKeyId) {
      const response = await client.send(
        new GetAccessKeyLastUsedCommand({ AccessKeyId: accessKeyId })
      );
      return {
        userName: response.UserName,
        lastUsedAt: response.AccessKeyLastUsed?.LastUsedDate?.toISOString(),
        serviceName: response.AccessKeyLastUsed?.ServiceName,
        region: response.AccessKeyLastUsed?.Region,
      };
    },
    async updateAccessKeyInactive(userName, accessKeyId) {
      await client.send(
        new UpdateAccessKeyCommand({
          UserName: userName,
          AccessKeyId: accessKeyId,
          Status: 'Inactive',
        })
      );
    },
  };
}

/**
 * Assumes the member executor role with the dedicated ExternalId and verifies,
 * before returning, that the assumed identity is the target account — the
 * confused-deputy guard fails closed here.
 */
export async function assumeExecutorRole(
  environment: NodeJS.ProcessEnv,
  target: AccessKeyTarget,
  stsClient: STSClient = new STSClient({ region: environment.AWS_REGION || 'us-east-1' })
): Promise<AssumedAccount> {
  const roleName = environment.RESPONSE_EXECUTOR_ROLE_NAME?.trim();
  if (!roleName) throw new Error('RESPONSE_EXECUTOR_ROLE_NAME is required for live checks');
  const externalId = environment.EXECUTOR_EXTERNAL_ID?.trim();
  if (!externalId) throw new Error('EXECUTOR_EXTERNAL_ID is required for live checks');

  const assumed = await stsClient.send(
    new AssumeRoleCommand({
      RoleArn: `arn:aws:iam::${target.accountId}:role/${roleName}`,
      RoleSessionName: 'khalifa-response-executor',
      ExternalId: externalId,
    })
  );
  const credentials = assumed.Credentials;
  if (!credentials?.AccessKeyId || !credentials.SecretAccessKey || !credentials.SessionToken) {
    throw new Error('AssumeRole returned incomplete credentials');
  }
  const identity = {
    accessKeyId: credentials.AccessKeyId,
    secretAccessKey: credentials.SecretAccessKey,
    sessionToken: credentials.SessionToken,
  };
  const caller = await new STSClient({
    region: environment.AWS_REGION || 'us-east-1',
    credentials: identity,
  }).send(new GetCallerIdentityCommand({}));
  if (caller.Account !== target.accountId) {
    throw new Error(
      `assumed identity account mismatch: wanted ${target.accountId}, got ${caller.Account ?? 'unknown'}`
    );
  }
  return { accountId: target.accountId, iam: sdkIamClient(identity, environment.AWS_REGION) };
}

async function defaultAlert(
  environment: NodeJS.ProcessEnv,
  sleep: (milliseconds: number, signal?: AbortSignal) => Promise<void>,
  event: ExecutionAlert,
  signal: AbortSignal | undefined
): Promise<void> {
  const topicArn = environment.ISSUES_TOPIC_ARN?.trim();
  if (!topicArn) throw new Error('ISSUES_TOPIC_ARN is required for execution alerts');
  const sns = new SNSClient({ region: environment.AWS_REGION || 'us-east-1' });
  for (let attempt = 1; ; attempt += 1) {
    try {
      await sns.send(
        new PublishCommand({
          TopicArn: topicArn,
          Subject: `Khalifa response executed: ${DEACTIVATE_ACCESS_KEY_ACTION} (${event.outcome})`,
          Message: JSON.stringify({
            source: 'khalifa-response-executor',
            action: DEACTIVATE_ACCESS_KEY_ACTION,
            ...event,
          }),
        })
      );
      return;
    } catch (error) {
      if (attempt >= ALERT_ATTEMPTS) throw error;
      await sleep(1_000 * attempt, signal);
    }
  }
}

export async function runResponseExecutor(
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: ResponseExecutorDependencies = {}
): Promise<ResponseExecutorResult> {
  const result = emptyResult();
  const mode = environment.RESPONSE_EXECUTOR_MODE?.trim() || 'verify';
  if (mode === 'off') return result;
  if (mode !== 'verify' && mode !== 'execute') {
    throw new Error(`RESPONSE_EXECUTOR_MODE must be 'off', 'verify', or 'execute' (got: ${mode})`);
  }
  const table = environment.RESPONSE_PROPOSALS_TABLE?.trim();
  if (!table) throw new Error('RESPONSE_PROPOSALS_TABLE is required');
  const endpoint = environment.NEPTUNE_ENDPOINT?.trim();
  if (!endpoint) throw new Error('NEPTUNE_ENDPOINT is required');
  const roleName = environment.RESPONSE_EXECUTOR_ROLE_NAME?.trim() || undefined;
  const externalId = environment.EXECUTOR_EXTERNAL_ID?.trim() || undefined;
  if (externalId && !roleName) {
    throw new Error('RESPONSE_EXECUTOR_ROLE_NAME is required when EXECUTOR_EXTERNAL_ID is set');
  }
  if (externalId !== undefined && externalId.length < 16) {
    throw new Error('EXECUTOR_EXTERNAL_ID must be at least 16 characters');
  }
  if (mode === 'execute') {
    if (!roleName) throw new Error('RESPONSE_EXECUTOR_ROLE_NAME is required in execute mode');
    if (!externalId) throw new Error('EXECUTOR_EXTERNAL_ID is required in execute mode');
    if (!environment.ISSUES_TOPIC_ARN?.trim()) {
      throw new Error('ISSUES_TOPIC_ARN is required in execute mode');
    }
  }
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
  const useLive = roleName !== undefined && externalId !== undefined;
  const assume =
    dependencies.assumeRole ||
    ((target: AccessKeyTarget) => assumeExecutorRole(environment, target));
  const alert =
    dependencies.alert ||
    ((event: ExecutionAlert) => defaultAlert(environment, sleep, event, signal));

  const neptuneClient =
    mode === 'verify' && !useLive && !dependencies.query
      ? new NeptuneRuntimeClient({ endpoint, region: environment.AWS_REGION })
      : undefined;
  const query =
    dependencies.query ||
    (neptuneClient ? (gremlin: string) => neptuneClient.executeQuery(gremlin) : undefined);
  if (neptuneClient) await neptuneClient.connect();
  const graphQuery: (gremlin: string) => Promise<unknown[]> =
    query ??
    (() => {
      throw new Error('graph query is not configured');
    });

  const claimProposal = async (proposalId: string, at: string): Promise<boolean> => {
    try {
      await docClient.send(
        new UpdateCommand({
          TableName: table,
          Key: { id: proposalId },
          UpdateExpression: 'SET #status = :executing, #history = list_append(#history, :entry)',
          ConditionExpression: '#status = :approved AND #expiresAt > :now',
          ExpressionAttributeNames: {
            '#status': 'status',
            '#history': 'statusHistory',
            '#expiresAt': 'expiresAt',
          },
          ExpressionAttributeValues: {
            ':executing': 'executing',
            ':approved': 'approved',
            ':now': at,
            ':entry': [
              { status: 'executing', at, by: 'response-executor', note: 'claimed for execution' },
            ],
          },
        })
      );
      return true;
    } catch (error) {
      if (isConditionalFailure(error)) return false;
      throw error;
    }
  };

  const finishProposal = async (proposalId: string, outcome: ExecutionOutcome, at: string) => {
    try {
      await docClient.send(
        new UpdateCommand({
          TableName: table,
          Key: { id: proposalId },
          UpdateExpression:
            'SET #status = :final, executedAt = :at, #result = :result, rollbackNote = :rollback, #history = list_append(#history, :entry)',
          ConditionExpression: '#status = :executing',
          ExpressionAttributeNames: {
            '#status': 'status',
            '#history': 'statusHistory',
            '#result': 'result',
          },
          ExpressionAttributeValues: {
            ':final': outcome.finalStatus,
            ':executing': 'executing',
            ':at': at,
            ':result': outcome.result,
            ':rollback': outcome.rollbackNote,
            ':entry': [
              {
                status: outcome.finalStatus,
                at,
                by: 'response-executor',
                note: outcome.alertReason,
              },
            ],
          },
        })
      );
    } catch (error) {
      // The execution already happened (or failed); a terminal-write problem
      // is counted and logged, and the alert still goes out — the row simply
      // shows `executing` until an operator reconciles it.
      result.failures += 1;
      logger.error(`Terminal write failed for proposal ${proposalId}: ${error}`);
    }
  };

  const raiseAlert = async (
    proposal: VerifiableProposal,
    outcome: ExecutionOutcome,
    at: string
  ) => {
    try {
      await alert({
        proposalId: proposal.id,
        accountId: proposal.target.accountId,
        resourceArn: proposal.target.resourceArn,
        outcome: outcome.alertOutcome,
        reason: outcome.alertReason.slice(0, MAX_REASON_LENGTH),
        at,
      });
    } catch (error) {
      result.alertFailures += 1;
      logger.error(
        `Execution alert failed for proposal ${proposal.id} (${outcome.alertOutcome}): ${error}`
      );
    }
  };

  try {
    while (!signal?.aborted) {
      result.polls += 1;
      let items: Record<string, unknown>[] = [];
      try {
        let exclusiveStartKey: Record<string, unknown> | undefined;
        for (let page = 0; page < MAX_SCAN_PAGES; page += 1) {
          const response = await docClient.send(
            new ScanCommand({
              TableName: table,
              Limit: SCAN_PAGE_SIZE,
              ProjectionExpression:
                'id, #status, #action, #target, verifiedAt, expiresAt, executedAt',
              ExpressionAttributeNames: {
                '#status': 'status',
                '#action': 'action',
                '#target': 'target',
              },
              ...(exclusiveStartKey ? { ExclusiveStartKey: exclusiveStartKey } : {}),
            })
          );
          items = items.concat((response.Items || []) as Record<string, unknown>[]);
          exclusiveStartKey = response.LastEvaluatedKey as Record<string, unknown> | undefined;
          if (!exclusiveStartKey) break;
        }
      } catch (error) {
        result.failures += 1;
        logger.error(`Proposal scan failed; retrying next poll: ${error}`);
        await sleep(pollSeconds * 1_000, signal);
        continue;
      }

      const nowDate = now();
      const nowMs = nowDate.getTime();
      const mapped = items
        .map(mapCandidate)
        .filter((proposal): proposal is VerifiableProposal => Boolean(proposal));

      const windowStart = nowMs - EXECUTION_WINDOW_MS;
      const executedByAccount = new Map<string, number>();
      let executedGlobal = 0;
      for (const proposal of mapped) {
        if (proposal.status !== 'succeeded' || !proposal.executedAt) continue;
        const executedAt = Date.parse(proposal.executedAt);
        if (!Number.isFinite(executedAt) || executedAt < windowStart) continue;
        executedGlobal += 1;
        const account = proposal.target.accountId;
        executedByAccount.set(account, (executedByAccount.get(account) ?? 0) + 1);
      }

      const due = mapped
        .filter(
          (proposal) =>
            proposal.status === 'approved' &&
            proposal.action === DEACTIVATE_ACCESS_KEY_ACTION &&
            (mode === 'execute' || !proposal.verifiedAt) &&
            Number.isFinite(Date.parse(proposal.expiresAt)) &&
            Date.parse(proposal.expiresAt) > nowMs
        )
        .sort((a, b) => a.id.localeCompare(b.id, 'en'))
        .slice(0, MAX_PROPOSALS_PER_POLL);
      result.candidates += due.length;

      for (const proposal of due) {
        const target = parseAccessKeyArn(proposal.target.resourceArn);

        if (mode === 'verify') {
          let outcome: VerificationOutcome;
          try {
            if (useLive) {
              if (!target) {
                outcome = {
                  outcome: 'blocked',
                  reasons: ['target.resourceArn is not an IAM access-key ARN'],
                  source: 'live',
                  checkedAt: nowDate.toISOString(),
                };
              } else if (
                proposal.target.accountId &&
                proposal.target.accountId !== target.accountId
              ) {
                outcome = {
                  outcome: 'blocked',
                  reasons: ['target.accountId does not match the key ARN'],
                  source: 'live',
                  checkedAt: nowDate.toISOString(),
                };
              } else {
                const assumed = await assume(target);
                if (assumed.accountId !== target.accountId) {
                  throw new Error('assumed identity account mismatch');
                }
                const check = await liveChecks(assumed.iam, target, proposal.target.params);
                outcome = {
                  outcome: check.outcome,
                  reasons: check.reasons,
                  source: 'live',
                  checkedAt: nowDate.toISOString(),
                };
              }
            } else {
              outcome = await verifyAccessKeyProposal(proposal, graphQuery, nowDate);
            }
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
                ExpressionAttributeValues: { ':at': outcome.checkedAt, ':verification': outcome },
              })
            );
            result.verified += 1;
            if (outcome.outcome === 'ready') result.ready += 1;
            else result.blocked += 1;
            logger.info('Proposal verified', {
              proposalId: proposal.id,
              outcome: outcome.outcome,
              source: outcome.source,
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
          continue;
        }

        // Execute mode.
        const targetProblem = !target
          ? 'target.resourceArn is not an IAM access-key ARN'
          : proposal.target.accountId && proposal.target.accountId !== target.accountId
            ? 'target.accountId does not match the key ARN'
            : undefined;
        if (targetProblem !== undefined || target === undefined) {
          const reason = targetProblem ?? 'target.resourceArn is not an IAM access-key ARN';
          const failure: ExecutionOutcome = {
            finalStatus: 'failed',
            alertOutcome: 'failed',
            alertReason: reason,
            result: { reason },
            rollbackNote: '',
          };
          let claimed = false;
          try {
            claimed = await claimProposal(proposal.id, nowDate.toISOString());
          } catch (error) {
            result.failures += 1;
            logger.error(`Claim failed for proposal ${proposal.id}: ${error}`);
            continue;
          }
          if (claimed) {
            result.executions += 1;
            result.failed += 1;
            const at = now().toISOString();
            await finishProposal(proposal.id, failure, at);
            await raiseAlert(proposal, failure, at);
          }
          continue;
        }

        const globalReached = executedGlobal >= MAX_GLOBAL_PER_DAY;
        const accountReached =
          (executedByAccount.get(target.accountId) ?? 0) >= MAX_PER_ACCOUNT_PER_DAY;
        if (globalReached || accountReached) {
          result.capSkipped += 1;
          logger.warn('Execution cap reached; proposal stays approved', {
            proposalId: proposal.id,
            accountId: target.accountId,
            globalExecuted: executedGlobal,
            accountExecuted: executedByAccount.get(target.accountId) ?? 0,
          });
          continue;
        }

        let claimed = false;
        try {
          claimed = await claimProposal(proposal.id, nowDate.toISOString());
        } catch (error) {
          result.failures += 1;
          logger.error(`Claim failed for proposal ${proposal.id}: ${error}`);
          continue;
        }
        if (!claimed) {
          result.skipped += 1;
          continue;
        }

        result.executions += 1;
        executedGlobal += 1;
        executedByAccount.set(target.accountId, (executedByAccount.get(target.accountId) ?? 0) + 1);

        let outcome: ExecutionOutcome;
        try {
          const assumed = await assume(target);
          if (assumed.accountId !== target.accountId) {
            throw new Error('assumed identity account mismatch');
          }
          outcome = await executeAccessKeyDeactivation(
            assumed.iam,
            target,
            proposal.target.params,
            nowDate
          );
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          outcome = {
            finalStatus: 'failed',
            alertOutcome: 'failed',
            alertReason: `execution setup failed: ${message}`,
            result: {
              accountId: target.accountId,
              resourceArn: proposal.target.resourceArn,
              accessKeyId: target.accessKeyId,
              userName: target.userName,
              reason: `execution setup failed: ${message}`,
              finishedAt: nowDate.toISOString(),
            },
            rollbackNote: '',
          };
        }

        if (outcome.finalStatus === 'succeeded') result.succeeded += 1;
        else result.failed += 1;

        const finishedAt = now().toISOString();
        await finishProposal(proposal.id, outcome, finishedAt);
        await raiseAlert(proposal, outcome, finishedAt);
        logger.info('Proposal executed', {
          proposalId: proposal.id,
          finalStatus: outcome.finalStatus,
          alertOutcome: outcome.alertOutcome,
        });
      }

      if (due.length > 0) {
        logger.info('Response executor poll', {
          poll: result.polls,
          verified: result.verified,
          ready: result.ready,
          blocked: result.blocked,
          executions: result.executions,
          succeeded: result.succeeded,
          failed: result.failed,
          capSkipped: result.capSkipped,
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
