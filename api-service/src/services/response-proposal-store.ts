import { randomBytes } from 'crypto';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';

// Response proposals (Phase 6 §4.2, 6b-1): candidate remediations recorded as
// rows, approved or denied by a human exactly once, and allowed to expire —
// the audit trail lives in the row itself. No executor exists yet: approvals
// record intent only, and every proposal dies at expiresAt whether or not it
// was approved. Executors (later slices) extend the status union and re-verify
// freshness before acting; this module deliberately has no path that touches
// AWS resources.

export type ResponseProposalStatus =
  'proposed' | 'approved' | 'denied' | 'expired' | 'executing' | 'succeeded' | 'failed';

// The §4.3 v1 catalogue — the ceiling, not a floor: each action still needs
// its own design note before any executor for it is built.
export const RESPONSE_ACTIONS = [
  'notify-owners',
  'draft-remediation-pr',
  'deactivate-iam-access-key',
  'revoke-role-sessions',
  'remove-security-group-ingress',
  'apply-s3-public-access-block',
] as const;
export type ResponseAction = (typeof RESPONSE_ACTIONS)[number];

export interface ProposalTarget {
  accountId: string;
  resourceArn: string;
  params: Record<string, string>;
}

export interface ProposalStatusEntry {
  status: ResponseProposalStatus;
  at: string;
  by: string;
  note: string;
}

// The executor's graph pre-check (slice 6b-2b, verify mode). Advisory only:
// execution re-checks freshness live before acting, and never trusts this.
export interface ProposalVerification {
  outcome: 'ready' | 'blocked';
  reasons: string[];
  source: string;
  checkedAt: string;
}

// The executor's execution record (slice 6b-2c): what was attempted and what
// the live state was before/after. `verified: 'unavailable'` marks the one
// ambiguous case — mutation acknowledged, post-verification unreadable.
export interface ProposalExecutionResult {
  accountId?: string;
  resourceArn?: string;
  accessKeyId?: string;
  userName?: string;
  statusBefore?: string;
  statusAfter?: string;
  verified?: boolean | 'unavailable';
  lastUsedAt?: string;
  lastUsedService?: string;
  lastUsedRegion?: string;
  reason?: string;
  finishedAt?: string;
}

export interface ResponseProposalRecord {
  id: string;
  action: ResponseAction;
  target: ProposalTarget;
  ruleId: string | null;
  issueId: string | null;
  reason: string;
  status: ResponseProposalStatus;
  requestedBy: string;
  requestedAt: string;
  expiresAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  statusHistory: ProposalStatusEntry[];
  /** Executor graph pre-check; null until the verify-mode worker records one. */
  verifiedAt: string | null;
  verification: ProposalVerification | null;
  /** Set when the executor claimed the proposal for execution. */
  executedAt: string | null;
  result: ProposalExecutionResult | null;
  rollbackNote: string | null;
}

export interface ResponseProposalFields {
  action: ResponseAction;
  target: ProposalTarget;
  ruleId: string | null;
  issueId: string | null;
  reason: string;
  expiresAt: string;
}

const MAX_REASON = 1_000;
const MAX_NOTE = 500;
const MAX_ARN = 512;
const MAX_ISSUE_ID = 128;
const MAX_PARAMS = 10;
const MAX_PARAM_KEY = 64;
const MAX_PARAM_VALUE = 512;
const MAX_PROPOSALS = 500;
const MAX_HISTORY = 50;
const MAX_VERIFICATION_REASON = 300;
const DAY_MS = 86_400_000;
const DEFAULT_EXPIRY_DAYS = 3;
const MAX_EXPIRY_DAYS = 30;

const ACCOUNT_ID_PATTERN = /^\d{12}$/;
const ARN_PATTERN = /^arn:aws[\w-]*:[\w-]+:[a-z0-9-]*:[0-9]{0,12}:.+/;
const RULE_ID_PATTERN = /^RULE-\d{3}$/;
// Crockford base32: no I, L, O, U; 26 characters (48-bit time + 80-bit random).
export const PROPOSAL_ID_PATTERN = /^[0-9A-HJKMNP-TV-Z]{26}$/;
// Never writable as a property name, in either direction.
const BLOCKED_PARAM_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const STATUSES: ResponseProposalStatus[] = [
  'proposed',
  'approved',
  'denied',
  'expired',
  'executing',
  'succeeded',
  'failed',
];
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Encodes a ULID from a millisecond timestamp and 10 random bytes. */
export function encodeUlid(timeMs: number, randomness: Uint8Array): string {
  if (!Number.isSafeInteger(timeMs) || timeMs < 0 || timeMs > 2 ** 48 - 1) {
    throw new Error('ULID time must be a 48-bit non-negative integer');
  }
  if (randomness.length !== 10) throw new Error('ULID randomness must be 10 bytes');

  let time = timeMs;
  const chars = new Array<string>(26);
  for (let index = 9; index >= 0; index--) {
    chars[index] = CROCKFORD[time % 32];
    time = Math.floor(time / 32);
  }
  let bits = 0;
  let value = 0;
  let position = 10;
  for (const byte of randomness) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      chars[position++] = CROCKFORD[(value >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return chars.join('');
}

export function createProposalId(now: number = Date.now()): string {
  return encodeUlid(now, randomBytes(10));
}

function trimmed(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  return text.length > 0 && text.length <= max ? text : null;
}

function parseTarget(raw: unknown): { target: ProposalTarget } | { error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { error: 'target must be an object with accountId and resourceArn' };
  }
  const body = raw as Record<string, unknown>;
  const accountId = trimmed(body.accountId, 12) ?? '';
  if (!ACCOUNT_ID_PATTERN.test(accountId)) {
    return { error: 'target.accountId must be a 12-digit AWS account ID' };
  }
  const resourceArn = trimmed(body.resourceArn, MAX_ARN) ?? '';
  if (!ARN_PATTERN.test(resourceArn)) {
    return { error: 'target.resourceArn must be an AWS resource ARN' };
  }

  const params: Record<string, string> = {};
  if (body.params !== undefined) {
    if (!body.params || typeof body.params !== 'object' || Array.isArray(body.params)) {
      return { error: 'target.params must be a flat object of strings' };
    }
    const entries = Object.entries(body.params as Record<string, unknown>);
    if (entries.length > MAX_PARAMS) {
      return { error: `target.params must have at most ${MAX_PARAMS} entries` };
    }
    const pairs: Array<[string, string]> = [];
    for (const [key, value] of entries) {
      const name = key.trim();
      if (!name || name.length > MAX_PARAM_KEY) {
        return { error: `target.params keys must be 1-${MAX_PARAM_KEY} characters` };
      }
      if (BLOCKED_PARAM_KEYS.has(name)) {
        return { error: `target.params keys may not be ${[...BLOCKED_PARAM_KEYS].join('/')}` };
      }
      const text = trimmed(value, MAX_PARAM_VALUE);
      if (text === null) {
        return { error: `target.params values must be strings of 1-${MAX_PARAM_VALUE} characters` };
      }
      pairs.push([name, text]);
    }
    // Object.fromEntries creates data properties, so even a hostile key could
    // never reach a prototype; the blocklist above keeps such keys out anyway.
    Object.assign(params, Object.fromEntries(pairs));
  }
  return { target: { accountId, resourceArn, params } };
}

export function parseResponseProposalFields(
  body: Record<string, unknown>,
  now: Date = new Date()
): { fields: ResponseProposalFields } | { error: string } {
  const action = body.action;
  if (!RESPONSE_ACTIONS.includes(action as ResponseAction)) {
    return { error: `action must be one of: ${RESPONSE_ACTIONS.join(', ')}` };
  }

  const parsed = parseTarget(body.target);
  if ('error' in parsed) return { error: parsed.error };

  const reason = trimmed(body.reason, MAX_REASON);
  if (!reason) return { error: `reason is required (1-${MAX_REASON} characters)` };

  let ruleId: string | null = null;
  if (body.ruleId !== undefined && body.ruleId !== null) {
    ruleId = trimmed(body.ruleId, 8) ?? '';
    if (!RULE_ID_PATTERN.test(ruleId)) return { error: 'ruleId must match ^RULE-\\d{3}$' };
  }
  let issueId: string | null = null;
  if (body.issueId !== undefined && body.issueId !== null) {
    issueId = trimmed(body.issueId, MAX_ISSUE_ID);
    if (!issueId) return { error: `issueId must be 1-${MAX_ISSUE_ID} characters` };
  }

  // Expiry is mandatory, like risk acceptance: an unapproved proposal dies
  // instead of waiting forever. The default is three days; the ceiling is 30.
  let expiresAt: string;
  if (body.expiresAt === undefined || body.expiresAt === null) {
    expiresAt = new Date(now.getTime() + DEFAULT_EXPIRY_DAYS * DAY_MS).toISOString();
  } else {
    const parsedExpiry =
      typeof body.expiresAt === 'string' ? Date.parse(body.expiresAt) : Number.NaN;
    if (!Number.isFinite(parsedExpiry)) {
      return { error: 'expiresAt must be an ISO timestamp' };
    }
    if (parsedExpiry <= now.getTime()) {
      return { error: 'expiresAt must be in the future' };
    }
    if (parsedExpiry > now.getTime() + MAX_EXPIRY_DAYS * DAY_MS) {
      return { error: `expiresAt must be within ${MAX_EXPIRY_DAYS} days` };
    }
    expiresAt = new Date(parsedExpiry).toISOString();
  }

  return {
    fields: {
      action: action as ResponseAction,
      target: parsed.target,
      ruleId,
      issueId,
      reason,
      expiresAt,
    },
  };
}

export function parseDecisionNote(
  body: Record<string, unknown>
): { note: string } | { error: string } {
  if (body.note === undefined || body.note === null) return { note: '' };
  const note = trimmed(body.note, MAX_NOTE);
  if (note === null) {
    return { error: `note must be a string of 1-${MAX_NOTE} characters` };
  }
  return { note };
}

/**
 * The status callers should see: proposed and approved proposals past their
 * expiry read as expired, without rewriting the row (the recorded status and
 * history stay as the audit trail).
 */
export function effectiveStatus(
  record: Pick<ResponseProposalRecord, 'status' | 'expiresAt'>,
  now: Date = new Date()
): ResponseProposalStatus {
  if (record.status !== 'proposed' && record.status !== 'approved') return record.status;
  const expiry = Date.parse(record.expiresAt);
  return Number.isFinite(expiry) && expiry <= now.getTime() ? 'expired' : record.status;
}

// Records come back from DynamoDB, not from this process, so every field is
// re-validated on read; a malformed row degrades to safe defaults.
export function mapResponseProposalRecord(record: Record<string, unknown>): ResponseProposalRecord {
  const text = (value: unknown, max: number): string =>
    typeof value === 'string' ? value.slice(0, max) : '';
  const targetRaw =
    record.target && typeof record.target === 'object' && !Array.isArray(record.target)
      ? (record.target as Record<string, unknown>)
      : {};
  const params: Record<string, string> = {};
  if (
    targetRaw.params &&
    typeof targetRaw.params === 'object' &&
    !Array.isArray(targetRaw.params)
  ) {
    const pairs: Array<[string, string]> = [];
    for (const [key, value] of Object.entries(targetRaw.params as Record<string, unknown>).slice(
      0,
      MAX_PARAMS
    )) {
      const name = key.slice(0, MAX_PARAM_KEY);
      if (BLOCKED_PARAM_KEYS.has(name)) continue;
      if (typeof value === 'string') pairs.push([name, value.slice(0, MAX_PARAM_VALUE)]);
    }
    // Data properties, never prototype writes; blocked keys are dropped above.
    Object.assign(params, Object.fromEntries(pairs));
  }
  const history: ProposalStatusEntry[] = Array.isArray(record.statusHistory)
    ? record.statusHistory
        .filter(
          (item): item is Record<string, unknown> =>
            Boolean(item) && typeof item === 'object' && !Array.isArray(item)
        )
        .map((item) => ({
          status: STATUSES.includes(item.status as ResponseProposalStatus)
            ? (item.status as ResponseProposalStatus)
            : 'proposed',
          at: text(item.at, 40),
          by: text(item.by, 320),
          note: text(item.note, MAX_NOTE),
        }))
        .slice(-MAX_HISTORY)
    : [];
  return {
    id: text(record.id, 26),
    action: RESPONSE_ACTIONS.includes(record.action as ResponseAction)
      ? (record.action as ResponseAction)
      : 'notify-owners',
    target: {
      accountId: text(targetRaw.accountId, 12),
      resourceArn: text(targetRaw.resourceArn, MAX_ARN),
      params,
    },
    ruleId: typeof record.ruleId === 'string' ? record.ruleId.slice(0, 8) : null,
    issueId: typeof record.issueId === 'string' ? record.issueId.slice(0, MAX_ISSUE_ID) : null,
    reason: text(record.reason, MAX_REASON),
    status: STATUSES.includes(record.status as ResponseProposalStatus)
      ? (record.status as ResponseProposalStatus)
      : 'proposed',
    requestedBy: text(record.requestedBy, 320),
    requestedAt: text(record.requestedAt, 40),
    expiresAt: text(record.expiresAt, 40),
    decidedBy: typeof record.decidedBy === 'string' ? record.decidedBy.slice(0, 320) : null,
    decidedAt: typeof record.decidedAt === 'string' ? record.decidedAt.slice(0, 40) : null,
    decisionNote:
      typeof record.decisionNote === 'string' ? record.decisionNote.slice(0, MAX_NOTE) : null,
    statusHistory: history,
    verifiedAt: typeof record.verifiedAt === 'string' ? record.verifiedAt.slice(0, 40) : null,
    verification: mapVerification(record.verification),
    executedAt: typeof record.executedAt === 'string' ? record.executedAt.slice(0, 40) : null,
    result: mapExecutionResult(record.result),
    rollbackNote:
      typeof record.rollbackNote === 'string' ? record.rollbackNote.slice(0, MAX_NOTE) : null,
  };
}

// The executor's execution record, re-validated and bounded on read.
function mapExecutionResult(raw: unknown): ProposalExecutionResult | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const record = raw as Record<string, unknown>;
  const text = (value: unknown, max: number): string | undefined =>
    typeof value === 'string' && value.length > 0 ? value.slice(0, max) : undefined;
  const verified =
    record.verified === true || record.verified === false || record.verified === 'unavailable'
      ? record.verified
      : undefined;
  return {
    accountId: text(record.accountId, 12),
    resourceArn: text(record.resourceArn, MAX_ARN),
    accessKeyId: text(record.accessKeyId, 128),
    userName: text(record.userName, 256),
    statusBefore: text(record.statusBefore, 32),
    statusAfter: text(record.statusAfter, 32),
    verified,
    lastUsedAt: text(record.lastUsedAt, 40),
    lastUsedService: text(record.lastUsedService, 128),
    lastUsedRegion: text(record.lastUsedRegion, 32),
    reason: text(record.reason, MAX_REASON),
    finishedAt: text(record.finishedAt, 40),
  };
}

// The executor's verdict, re-validated on read; a malformed value degrades to
// "no verification recorded" rather than reaching a response.
function mapVerification(raw: unknown): ProposalVerification | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const record = raw as Record<string, unknown>;
  if (record.outcome !== 'ready' && record.outcome !== 'blocked') return null;
  const reasons = Array.isArray(record.reasons)
    ? record.reasons
        .filter((reason): reason is string => typeof reason === 'string')
        .slice(0, 10)
        .map((reason) => reason.slice(0, MAX_VERIFICATION_REASON))
    : [];
  return {
    outcome: record.outcome,
    reasons,
    source: typeof record.source === 'string' ? record.source.slice(0, 32) : '',
    checkedAt: typeof record.checkedAt === 'string' ? record.checkedAt.slice(0, 40) : '',
  };
}

function isConditionalFailure(error: unknown): boolean {
  return error instanceof Error && error.name === 'ConditionalCheckFailedException';
}

export type DecideResult =
  { ok: true; proposal: ResponseProposalRecord } | { ok: false; reason: 'not-found' | 'conflict' };

export class ResponseProposalStore {
  private docClient: DynamoDBDocumentClient;
  private tableName: string;

  constructor(tableName: string = process.env.RESPONSE_PROPOSALS_TABLE || 'ResponseProposals') {
    const client = new DynamoDBClient({
      region: process.env.AWS_REGION || 'us-east-1',
    });
    this.docClient = DynamoDBDocumentClient.from(client);
    this.tableName = tableName;
  }

  async listProposals(): Promise<{ items: ResponseProposalRecord[]; truncated: boolean }> {
    const result = await this.docClient.send(
      new ScanCommand({ TableName: this.tableName, Limit: MAX_PROPOSALS + 1 })
    );
    const records = (result.Items || []) as Record<string, unknown>[];
    const items = records
      .slice(0, MAX_PROPOSALS)
      .map(mapResponseProposalRecord)
      .filter((item) => item.id)
      // ULIDs are time-sortable; newest first.
      .sort((a, b) => b.id.localeCompare(a.id, 'en'));
    return { items, truncated: records.length > MAX_PROPOSALS };
  }

  async getProposal(id: string): Promise<ResponseProposalRecord | null> {
    const result = await this.docClient.send(
      new GetCommand({ TableName: this.tableName, Key: { id } })
    );
    return result.Item ? mapResponseProposalRecord(result.Item as Record<string, unknown>) : null;
  }

  async createProposal(
    fields: ResponseProposalFields,
    actor: string,
    id: string = createProposalId()
  ): Promise<ResponseProposalRecord> {
    const now = new Date().toISOString();
    const item: ResponseProposalRecord = {
      id,
      ...fields,
      status: 'proposed',
      requestedBy: actor,
      requestedAt: now,
      decidedBy: null,
      decidedAt: null,
      decisionNote: null,
      statusHistory: [{ status: 'proposed', at: now, by: actor, note: '' }],
      verifiedAt: null,
      verification: null,
      executedAt: null,
      result: null,
      rollbackNote: null,
    };
    await this.docClient.send(
      new PutCommand({
        TableName: this.tableName,
        Item: item,
        // A generated ULID collides only on a bug; refuse rather than overwrite.
        ConditionExpression: 'attribute_not_exists(id)',
      })
    );
    return item;
  }

  /**
   * Records the one decision a proposal ever gets. The conditional write on
   * status + expiry makes the approval single-use even under concurrent
   * approvers; a conflict means the proposal was decided (or expired) already.
   */
  async decideProposal(
    id: string,
    decision: 'approved' | 'denied',
    note: string,
    actor: string,
    now: Date = new Date()
  ): Promise<DecideResult> {
    const existing = await this.docClient.send(
      new GetCommand({ TableName: this.tableName, Key: { id } })
    );
    if (!existing.Item) return { ok: false, reason: 'not-found' };
    const current = mapResponseProposalRecord(existing.Item as Record<string, unknown>);
    const at = now.toISOString();
    if (effectiveStatus(current, now) !== 'proposed') {
      return { ok: false, reason: 'conflict' };
    }
    const item: ResponseProposalRecord = {
      ...current,
      status: decision,
      decidedBy: actor,
      decidedAt: at,
      decisionNote: note || null,
      statusHistory: [...current.statusHistory, { status: decision, at, by: actor, note }].slice(
        -MAX_HISTORY
      ),
    };
    try {
      await this.docClient.send(
        new PutCommand({
          TableName: this.tableName,
          Item: item,
          ConditionExpression: '#status = :proposed AND #expiresAt > :now',
          ExpressionAttributeNames: { '#status': 'status', '#expiresAt': 'expiresAt' },
          ExpressionAttributeValues: { ':proposed': 'proposed', ':now': at },
        })
      );
      return { ok: true, proposal: item };
    } catch (error) {
      if (isConditionalFailure(error)) return { ok: false, reason: 'conflict' };
      throw error;
    }
  }
}
