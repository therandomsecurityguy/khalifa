import type { Request, Response } from 'express';

const getRuleStatusCounts = jest.fn();
const getAllQuality = jest.fn();

jest.mock('@khalifa/risk-engine', () => ({
  ...jest.requireActual('@khalifa/risk-engine'),
  DynamoDBIssueRepository: jest.fn().mockImplementation(() => ({ getRuleStatusCounts })),
  RuleQualityStore: jest.fn().mockImplementation(() => ({ getAll: getAllQuality })),
}));

let route: typeof import('../routes/rules');

function call() {
  const res: any = { statusCode: 200 };
  res.status = (code: number) => Object.assign(res, { statusCode: code });
  res.json = (body: unknown) => Object.assign(res, { body });
  return route.getRuleQuality({} as Request, res as Response).then(() => res);
}

describe('GET /rules/quality', () => {
  beforeAll(async () => {
    route = await import('../routes/rules');
  });
  beforeEach(() => {
    getRuleStatusCounts.mockReset();
    getAllQuality.mockReset();
    getAllQuality.mockResolvedValue([]);
  });

  it('joins the lifecycle counts with the catalogue and ranks noisy rules first', async () => {
    getRuleStatusCounts.mockResolvedValue({
      'RULE-006': { open: 40, suppressed: 12, resolved: 8, corroborated: 6, labeled: 10 },
      'RULE-002': { open: 3, suppressed: 1, resolved: 19 },
    });

    const res = await call();

    expect(res.statusCode).toBe(200);
    expect(res.body.rules.map((rule: any) => [rule.ruleId, rule.verdict])).toEqual([
      ['RULE-006', 'noisy'],
      ['RULE-002', 'reliable'],
    ]);
    const noisy = res.body.rules[0];
    expect(noisy).toMatchObject({
      name: 'Cross-Account IAM Trust with Wildcard Resource Access',
      ownerTeam: 'iam-security',
      severityHint: 'critical',
      enabled: true,
      autoTicket: false,
      inCatalogue: true,
      handled: 20,
      dismissalRate: 0.6,
      corroborated: 6,
      labeled: 10,
      corroborationRate: 0.6,
    });
    expect(res.body.thresholds).toEqual({
      minHandled: 10,
      reliableDismissalRate: 0.2,
      noisyDismissalRate: 0.5,
    });
    expect(Date.parse(res.body.generatedAt)).not.toBeNaN();
  });

  it('flags rules that no longer exist in the catalogue', async () => {
    getRuleStatusCounts.mockResolvedValue({
      'RULE-OLD': { open: 0, suppressed: 0, resolved: 4 },
    });

    const res = await call();

    expect(res.body.rules[0]).toMatchObject({
      ruleId: 'RULE-OLD',
      name: 'RULE-OLD',
      inCatalogue: false,
      verdict: 'insufficient-data',
    });
  });

  it('answers 500 when the issue store is unreadable', async () => {
    getRuleStatusCounts.mockRejectedValue(new Error('denied'));
    const res = await call();
    expect(res.statusCode).toBe(500);
  });

  it('serves the stored snapshot and its timestamp when one exists', async () => {
    getAllQuality.mockResolvedValue([
      {
        ruleId: 'RULE-006',
        open: 40,
        suppressed: 12,
        resolved: 8,
        corroborated: 6,
        labeled: 10,
        corroborationRate: 0.6,
        handled: 20,
        dismissalRate: 0.6,
        verdict: 'noisy',
        evaluatedAt: '2026-11-01T02:00:00.000Z',
      },
      {
        ruleId: 'RULE-002',
        open: 3,
        suppressed: 1,
        resolved: 19,
        corroborationRate: null,
        handled: 20,
        dismissalRate: 0.05,
        verdict: 'reliable',
        evaluatedAt: '2026-11-01T03:00:00.000Z',
      },
    ]);

    const res = await call();

    expect(res.statusCode).toBe(200);
    expect(getRuleStatusCounts).not.toHaveBeenCalled();
    expect(res.body.rules.map((rule: any) => [rule.ruleId, rule.verdict])).toEqual([
      ['RULE-006', 'noisy'],
      ['RULE-002', 'reliable'],
    ]);
    expect(res.body.rules[0]).toMatchObject({ name: expect.any(String), inCatalogue: true });
    // The stored noisy verdict holds ticketing; the reliable one does not.
    expect(res.body.rules[0]).toMatchObject({ autoTicketGated: true });
    expect(res.body.rules[1]).toMatchObject({ autoTicketGated: false });
    expect(res.body.generatedAt).toBe('2026-11-01T03:00:00.000Z');
  });

  it('falls back to live counts when the store is unreadable or empty', async () => {
    getAllQuality.mockRejectedValue(new Error('denied'));
    getRuleStatusCounts.mockResolvedValue({
      'RULE-002': { open: 3, suppressed: 1, resolved: 19 },
      'RULE-006': { open: 40, suppressed: 12, resolved: 8 },
    });

    const res = await call();

    expect(res.statusCode).toBe(200);
    expect(res.body.rules[0]).toMatchObject({ ruleId: 'RULE-006', verdict: 'noisy' });
    // The live fallback never claims a hold: only a stored snapshot gates.
    expect(res.body.rules[0]).toMatchObject({ autoTicketGated: false });
    expect(Date.parse(res.body.generatedAt)).not.toBeNaN();
    expect(getRuleStatusCounts).toHaveBeenCalledTimes(1);
  });
});
