import type { Response } from 'express';
import type { ResponseProposalRecord } from '../services/response-proposal-store';

const listProposals = jest.fn();
const createProposal = jest.fn();
const getProposal = jest.fn();
const decideProposal = jest.fn();

jest.mock('../services/response-proposal-store', () => ({
  ...jest.requireActual('../services/response-proposal-store'),
  ResponseProposalStore: jest.fn(() => ({
    listProposals,
    createProposal,
    getProposal,
    decideProposal,
  })),
}));

import {
  PROPOSAL_ID_PATTERN,
  createProposalId,
  effectiveStatus,
  encodeUlid,
  mapResponseProposalRecord,
  parseDecisionNote,
  parseResponseProposalFields,
} from '../services/response-proposal-store';
import {
  approveResponseProposal,
  createResponseProposal,
  denyResponseProposal,
  getResponseProposal,
  listResponseProposals,
} from '../routes/response-proposals';

const ACCOUNT = '111122223333';
const ARN = 'arn:aws:iam::111122223333:access-key/AKIAEXAMPLE';
const ANALYST = { user: { email: 'analyst@example.com' } };
const ADMIN = { user: { email: 'admin@example.com' } };

const proposal: ResponseProposalRecord = {
  id: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B',
  action: 'deactivate-iam-access-key',
  target: { accountId: ACCOUNT, resourceArn: ARN, params: {} },
  ruleId: null,
  issueId: null,
  reason: 'Exposed key in a public repository',
  status: 'proposed',
  requestedBy: 'analyst@example.com',
  requestedAt: '2026-11-29T10:00:00.000Z',
  expiresAt: '2026-12-02T10:00:00.000Z',
  decidedBy: null,
  decidedAt: null,
  decisionNote: null,
  statusHistory: [
    { status: 'proposed', at: '2026-11-29T10:00:00.000Z', by: 'analyst@example.com', note: '' },
  ],
  verifiedAt: null,
  verification: null,
  executedAt: null,
  result: null,
  rollbackNote: null,
};

const validBody = () => ({
  action: 'deactivate-iam-access-key',
  target: { accountId: ACCOUNT, resourceArn: ARN },
  reason: 'Exposed key in a public repository',
});

describe('ULIDs', () => {
  it('encodes the Crockford alphabet with a sortable time prefix', () => {
    const zeros = new Uint8Array(10);
    expect(encodeUlid(0, zeros)).toBe('0'.repeat(26));
    expect(encodeUlid(1, zeros)).toBe(`0000000001${'0'.repeat(16)}`);
    expect(encodeUlid(31, zeros)).toBe(`000000000Z${'0'.repeat(16)}`);
    expect(encodeUlid(32, zeros)).toBe(`0000000010${'0'.repeat(16)}`);
  });

  it('generates 26-character ids from the allowed alphabet, in time order', () => {
    const base = Date.parse('2026-11-29T10:00:00Z');
    const early = createProposalId(base);
    const late = createProposalId(base + 1_000);
    expect(PROPOSAL_ID_PATTERN.test(early)).toBe(true);
    expect(PROPOSAL_ID_PATTERN.test(late)).toBe(true);
    expect(early.localeCompare(late, 'en')).toBeLessThan(0);
    expect(early).not.toMatch(/[ILOU]/);
  });
});

describe('parseResponseProposalFields', () => {
  const now = new Date('2026-11-29T10:00:00Z');

  it('accepts a valid proposal and defaults expiry to three days', () => {
    const parsed = parseResponseProposalFields(validBody(), now);
    expect(parsed).toEqual({
      fields: {
        action: 'deactivate-iam-access-key',
        target: { accountId: ACCOUNT, resourceArn: ARN, params: {} },
        ruleId: null,
        issueId: null,
        reason: 'Exposed key in a public repository',
        expiresAt: '2026-12-02T10:00:00.000Z',
      },
    });
  });

  it('accepts optional rule, issue, params, and an explicit expiry', () => {
    const parsed = parseResponseProposalFields(
      {
        ...validBody(),
        ruleId: 'RULE-018',
        issueId: 'RULE-018-abc123',
        expiresAt: '2026-12-01T00:00:00Z',
        target: {
          accountId: ACCOUNT,
          resourceArn: ARN,
          params: { keyId: 'AKIAEXAMPLE', scope: 'one-key' },
        },
      },
      now
    );
    expect(parsed).toMatchObject({
      fields: {
        ruleId: 'RULE-018',
        issueId: 'RULE-018-abc123',
        expiresAt: '2026-12-01T00:00:00.000Z',
        target: { params: { keyId: 'AKIAEXAMPLE', scope: 'one-key' } },
      },
    });
  });

  it.each([
    [{ ...validBody(), action: 'rm -rf' }, 'action must be one of'],
    [{ ...validBody(), reason: '' }, 'reason is required'],
    [{ ...validBody(), target: { accountId: '123', resourceArn: ARN } }, 'accountId'],
    [{ ...validBody(), target: { accountId: ACCOUNT, resourceArn: 'not-an-arn' } }, 'resourceArn'],
    [
      {
        ...validBody(),
        target: {
          accountId: ACCOUNT,
          resourceArn: ARN,
          params: Object.fromEntries(Array.from({ length: 11 }, (_v, i) => [`k${i}`, 'v'])),
        },
      },
      'at most 10 entries',
    ],
    [
      { ...validBody(), target: { accountId: ACCOUNT, resourceArn: ARN, params: { k: 1 } } },
      'params values',
    ],
    [
      {
        ...validBody(),
        target: {
          accountId: ACCOUNT,
          resourceArn: ARN,
          params: JSON.parse('{"__proto__":"boom"}'),
        },
      },
      'may not be',
    ],
    [{ ...validBody(), ruleId: 'RULE-18' }, 'ruleId must match'],
    [{ ...validBody(), issueId: '' }, 'issueId must be'],
    [{ ...validBody(), expiresAt: '2026-11-29T09:00:00Z' }, 'in the future'],
    [{ ...validBody(), expiresAt: '2027-01-29T10:00:01Z' }, 'within 30 days'],
    [{ ...validBody(), expiresAt: 'never' }, 'expiresAt must be an ISO timestamp'],
  ])('rejects invalid input: %j', (body, message) => {
    const parsed = parseResponseProposalFields(body as Record<string, unknown>, now);
    expect(parsed).toHaveProperty('error');
    if ('error' in parsed) expect(parsed.error).toContain(message);
  });
});

describe('parseDecisionNote', () => {
  it('defaults to empty and bounds the note', () => {
    expect(parseDecisionNote({})).toEqual({ note: '' });
    expect(parseDecisionNote({ note: 'verified with the owner' })).toEqual({
      note: 'verified with the owner',
    });
    expect(parseDecisionNote({ note: 'x'.repeat(501) })).toHaveProperty('error');
  });
});

describe('effectiveStatus', () => {
  const now = new Date('2026-11-29T10:00:00Z');
  it('reads proposed and approved proposals past expiry as expired', () => {
    expect(effectiveStatus({ status: 'proposed', expiresAt: '2026-11-28T10:00:00Z' }, now)).toBe(
      'expired'
    );
    expect(effectiveStatus({ status: 'approved', expiresAt: '2026-11-28T10:00:00Z' }, now)).toBe(
      'expired'
    );
    expect(effectiveStatus({ status: 'proposed', expiresAt: '2026-12-02T10:00:00Z' }, now)).toBe(
      'proposed'
    );
    expect(effectiveStatus({ status: 'denied', expiresAt: '2026-11-28T10:00:00Z' }, now)).toBe(
      'denied'
    );
  });
});

describe('mapResponseProposalRecord', () => {
  it('re-validates rows read from DynamoDB', () => {
    const mapped = mapResponseProposalRecord({
      id: proposal.id,
      action: 'rm -rf',
      target: { accountId: ACCOUNT, resourceArn: ARN, params: { a: 'b' } },
      reason: 'why',
      status: 'weird',
      statusHistory: [{ status: 'proposed', at: 'x', by: 'y' }],
    });
    expect(mapped.action).toBe('notify-owners');
    expect(mapped.status).toBe('proposed');
    expect(mapped.target.params).toEqual({ a: 'b' });
    expect(mapped.statusHistory).toEqual([{ status: 'proposed', at: 'x', by: 'y', note: '' }]);
  });

  it('drops prototype-polluting param keys read from DynamoDB', () => {
    const mapped = mapResponseProposalRecord({
      id: proposal.id,
      target: {
        accountId: ACCOUNT,
        resourceArn: ARN,
        params: JSON.parse('{"__proto__":"boom","a":"b"}'),
      },
    });
    expect(mapped.target.params).toEqual({ a: 'b' });
    expect(({} as Record<string, unknown>).boom).toBeUndefined();
  });

  it('surfaces a bounded executor verification and degrades a malformed one', () => {
    const mapped = mapResponseProposalRecord({
      id: proposal.id,
      verifiedAt: '2026-11-30T10:00:00.000Z',
      verification: {
        outcome: 'blocked',
        reasons: ['first', 'x'.repeat(400), 42],
        source: 'graph',
        checkedAt: '2026-11-30T10:00:00.000Z',
      },
    });
    expect(mapped.verifiedAt).toBe('2026-11-30T10:00:00.000Z');
    expect(mapped.verification).toEqual({
      outcome: 'blocked',
      reasons: ['first', 'x'.repeat(300)],
      source: 'graph',
      checkedAt: '2026-11-30T10:00:00.000Z',
    });

    expect(
      mapResponseProposalRecord({ id: proposal.id, verification: { outcome: 'maybe' } })
        .verification
    ).toBeNull();
    expect(
      mapResponseProposalRecord({ id: proposal.id, verification: 'nope' }).verification
    ).toBeNull();
  });

  it('surfaces a bounded execution result and rollback note', () => {
    const mapped = mapResponseProposalRecord({
      id: proposal.id,
      status: 'succeeded',
      executedAt: '2026-11-30T10:00:00.000Z',
      result: {
        accountId: ACCOUNT,
        resourceArn: ARN,
        accessKeyId: 'AKIAEXAMPLE',
        userName: 'deploy',
        statusBefore: 'Active',
        statusAfter: 'Inactive',
        verified: true,
        lastUsedAt: '2026-11-20T00:00:00.000Z',
        reason: 'x'.repeat(2_000),
      },
      rollbackNote: 'Re-activate with iam:UpdateAccessKey Status=Active',
    });
    expect(mapped.status).toBe('succeeded');
    expect(mapped.executedAt).toBe('2026-11-30T10:00:00.000Z');
    expect(mapped.result).toMatchObject({ verified: true, statusAfter: 'Inactive' });
    expect(mapped.result?.reason).toHaveLength(1_000);
    expect(mapped.rollbackNote).toContain('Re-activate');

    expect(mapResponseProposalRecord({ id: proposal.id, result: 'nope' }).result).toBeNull();
    const odd = mapResponseProposalRecord({ id: proposal.id, result: { verified: 'maybe' } });
    expect(odd.result?.verified).toBeUndefined();
  });
});

function call(handler: (req: any, res: Response) => Promise<void>, req: any) {
  const res: any = { statusCode: 200 };
  res.status = (code: number) => Object.assign(res, { statusCode: code });
  res.json = (body: unknown) => Object.assign(res, { body });
  return handler(req, res as Response).then(() => res);
}

beforeEach(() => {
  listProposals.mockReset();
  createProposal.mockReset();
  getProposal.mockReset();
  decideProposal.mockReset();
});

describe('response proposal routes', () => {
  it('lists proposals with the truncation flag', async () => {
    listProposals.mockResolvedValue({ items: [proposal], truncated: false });
    const res = await call(listResponseProposals, {});
    expect(res.body).toEqual({ items: [proposal], truncated: false });
  });

  it('creates from the verified actor and rejects invalid actions', async () => {
    createProposal.mockResolvedValue(proposal);

    const created = await call(createResponseProposal, { ...ANALYST, body: validBody() });
    expect(created.body.proposal).toEqual(proposal);
    expect(createProposal).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'deactivate-iam-access-key' }),
      'analyst@example.com'
    );

    const badAction = await call(createResponseProposal, {
      ...ANALYST,
      body: { ...validBody(), action: 'delete-everything' },
    });
    expect(badAction.statusCode).toBe(400);
    expect(createProposal).toHaveBeenCalledTimes(1);

    const anonymous = await call(createResponseProposal, { body: validBody() });
    expect(anonymous.statusCode).toBe(401);
  });

  it('gets by ULID and 404s malformed ids without a lookup', async () => {
    getProposal.mockResolvedValue(proposal);
    const found = await call(getResponseProposal, { params: { id: proposal.id } });
    expect(found.body.proposal).toEqual(proposal);

    const bad = await call(getResponseProposal, { params: { id: 'not-a-ulid' } });
    expect(bad.statusCode).toBe(404);
    expect(getProposal).toHaveBeenCalledTimes(1);
  });

  it('approves and denies with the admin actor and the note', async () => {
    decideProposal.mockResolvedValue({
      ok: true,
      proposal: { ...proposal, status: 'approved', decidedBy: 'admin@example.com' },
    });

    const approved = await call(approveResponseProposal, {
      ...ADMIN,
      params: { id: proposal.id },
      body: { note: 'verified with the owner' },
    });
    expect(decideProposal).toHaveBeenCalledWith(
      proposal.id,
      'approved',
      'verified with the owner',
      'admin@example.com'
    );
    expect(approved.body.proposal.status).toBe('approved');

    decideProposal.mockResolvedValue({ ok: true, proposal: { ...proposal, status: 'denied' } });
    const denied = await call(denyResponseProposal, { ...ADMIN, params: { id: proposal.id } });
    expect(decideProposal).toHaveBeenLastCalledWith(proposal.id, 'denied', '', 'admin@example.com');
    expect(denied.body.proposal.status).toBe('denied');
  });

  it('maps not-found and single-use conflicts', async () => {
    decideProposal.mockResolvedValueOnce({ ok: false, reason: 'not-found' });
    const missing = await call(approveResponseProposal, { ...ADMIN, params: { id: proposal.id } });
    expect(missing.statusCode).toBe(404);

    decideProposal.mockResolvedValueOnce({ ok: false, reason: 'conflict' });
    const decided = await call(denyResponseProposal, { ...ADMIN, params: { id: proposal.id } });
    expect(decided.statusCode).toBe(409);
    expect(decided.body.message).toContain('not awaiting a decision');
  });

  it('requires an admin actor for decisions at the handler boundary', async () => {
    const anonymous = await call(approveResponseProposal, { params: { id: proposal.id } });
    expect(anonymous.statusCode).toBe(401);
    expect(decideProposal).not.toHaveBeenCalled();
  });
});
