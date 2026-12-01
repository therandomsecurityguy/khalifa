import type { Request, Response } from 'express';

const getIssueById = jest.fn();
const addIssueCommentInStore = jest.fn();
const assignIssueInStore = jest.fn();

jest.mock('@khalifa/risk-engine', () => ({
  DynamoDBIssueRepository: jest.fn().mockImplementation(() => ({
    getIssueById,
    addIssueComment: addIssueCommentInStore,
    assignIssue: assignIssueInStore,
  })),
  issueSlo: jest.fn(() => undefined),
  PostureTrendStore: jest.fn().mockImplementation(() => ({})),
  getRuleById: jest.fn(),
}));

jest.mock('../services/api-dependencies', () => ({
  getApiNeptuneClient: () => ({ getResources: jest.fn() }),
}));

let addIssueComment: typeof import('../routes/issues').addIssueComment;
let assignIssue: typeof import('../routes/issues').assignIssue;

function response(): Response & { statusCode: number; body?: unknown } {
  const res: any = { statusCode: 200 };
  res.status = (statusCode: number) => Object.assign(res, { statusCode });
  res.json = (body: unknown) => Object.assign(res, { body });
  return res as unknown as Response & { statusCode: number; body?: unknown };
}

const stored = { id: 'issue-id', ruleId: 'RULE-001', status: 'open' };
const user = { sub: 'sub-1', email: 'analyst@example.com', groups: [], tokenUse: 'id' };

describe('issue case-management routes', () => {
  beforeAll(async () => {
    ({ addIssueComment, assignIssue } = await import('../routes/issues'));
  });

  beforeEach(() => {
    getIssueById.mockReset().mockResolvedValue(stored);
    addIssueCommentInStore.mockReset();
    assignIssueInStore.mockReset();
  });

  describe('POST /issues/:id/comments', () => {
    it('appends the comment with the verified actor and trims the body', async () => {
      const comment = {
        id: 'comment-1',
        author: 'analyst@example.com',
        at: '2026-12-01T10:00:00.000Z',
        body: 'Waiting on the owner',
      };
      addIssueCommentInStore.mockResolvedValue(comment);

      const res = response();
      await addIssueComment(
        {
          params: { id: 'issue-id' },
          body: { body: '  Waiting on the owner  ' },
          user,
        } as unknown as Request<{
          id: string;
        }>,
        res
      );

      expect(res.body).toEqual({ comment });
      expect(addIssueCommentInStore).toHaveBeenCalledWith(
        { id: 'issue-id', ruleId: 'RULE-001' },
        { author: 'analyst@example.com', body: 'Waiting on the owner' }
      );
    });

    it.each([
      ['an empty body', { body: '   ' }, 400],
      ['an oversized body', { body: 'x'.repeat(2_001) }, 400],
    ])('rejects %s', async (_name, body, statusCode) => {
      const res = response();
      await addIssueComment(
        { params: { id: 'issue-id' }, body, user } as unknown as Request<{ id: string }>,
        res
      );
      expect(res.statusCode).toBe(statusCode);
      expect(addIssueCommentInStore).not.toHaveBeenCalled();
    });

    it('answers 401 without an actor, 404 for a missing issue, and 409 on a lost race', async () => {
      const anonymous = response();
      await addIssueComment(
        { params: { id: 'issue-id' }, body: { body: 'x' } } as unknown as Request<{ id: string }>,
        anonymous
      );
      expect(anonymous.statusCode).toBe(401);

      getIssueById.mockResolvedValue(null);
      const missing = response();
      await addIssueComment(
        { params: { id: 'gone' }, body: { body: 'x' }, user } as unknown as Request<{ id: string }>,
        missing
      );
      expect(missing.statusCode).toBe(404);

      getIssueById.mockResolvedValue(stored);
      addIssueCommentInStore.mockResolvedValue(null);
      const raced = response();
      await addIssueComment(
        { params: { id: 'issue-id' }, body: { body: 'x' }, user } as unknown as Request<{
          id: string;
        }>,
        raced
      );
      expect(raced.statusCode).toBe(409);
    });
  });

  describe('PUT /issues/:id/assignee', () => {
    it('assigns a trimmed owner and clears with null', async () => {
      assignIssueInStore.mockResolvedValue(true);

      const assigned = response();
      await assignIssue(
        {
          params: { id: 'issue-id' },
          body: { assignee: ' owner@example.com ' },
          user,
        } as unknown as Request<{ id: string }>,
        assigned
      );
      expect(assigned.body).toEqual({ id: 'issue-id', assignee: 'owner@example.com' });
      expect(assignIssueInStore).toHaveBeenCalledWith(
        { id: 'issue-id', ruleId: 'RULE-001' },
        'owner@example.com',
        'analyst@example.com'
      );

      const cleared = response();
      await assignIssue(
        {
          params: { id: 'issue-id' },
          body: { assignee: null },
          user,
        } as unknown as Request<{ id: string }>,
        cleared
      );
      expect(cleared.body).toEqual({ id: 'issue-id', assignee: null });
      expect(assignIssueInStore).toHaveBeenLastCalledWith(
        { id: 'issue-id', ruleId: 'RULE-001' },
        null,
        'analyst@example.com'
      );
    });

    it.each([
      ['a missing field', {}, 400],
      ['a non-string value', { assignee: 42 }, 400],
      ['an oversized value', { assignee: 'x'.repeat(321) }, 400],
    ])('rejects %s', async (_name, body, statusCode) => {
      const res = response();
      await assignIssue(
        { params: { id: 'issue-id' }, body, user } as unknown as Request<{ id: string }>,
        res
      );
      expect(res.statusCode).toBe(statusCode);
      expect(assignIssueInStore).not.toHaveBeenCalled();
    });

    it('explains a resolved issue when the guard refuses the write', async () => {
      getIssueById.mockResolvedValue({ ...stored, status: 'resolved' });
      assignIssueInStore.mockResolvedValue(false);

      const res = response();
      await assignIssue(
        {
          params: { id: 'issue-id' },
          body: { assignee: 'owner@example.com' },
          user,
        } as unknown as Request<{ id: string }>,
        res
      );

      expect(res.statusCode).toBe(409);
      expect((res.body as { message: string }).message).toContain('Resolved issues');
    });

    it('answers 401 without an actor and 404 for a missing issue', async () => {
      const anonymous = response();
      await assignIssue(
        {
          params: { id: 'issue-id' },
          body: { assignee: 'owner@example.com' },
        } as unknown as Request<{ id: string }>,
        anonymous
      );
      expect(anonymous.statusCode).toBe(401);

      getIssueById.mockResolvedValue(null);
      const missing = response();
      await assignIssue(
        {
          params: { id: 'gone' },
          body: { assignee: 'owner@example.com' },
          user,
        } as unknown as Request<{ id: string }>,
        missing
      );
      expect(missing.statusCode).toBe(404);
    });
  });
});
