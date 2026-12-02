import type { Response } from 'express';

const listInvocationAnomalies = jest.fn();
const lastCloudTrailAnomalyObservedAt = jest.fn();

jest.mock('../services/api-dependencies', () => ({
  getApiNeptuneClient: () => ({
    listInvocationAnomalies,
    lastCloudTrailAnomalyObservedAt,
  }),
}));
jest.mock('@khalifa/risk-engine', () => ({
  DynamoDBIssueRepository: jest.fn(() => ({ getOpenIssuesByResourceArn: jest.fn() })),
}));

let route: typeof import('../routes/ai');

function call(handler: (req: any, res: Response) => Promise<void>, req: any) {
  const res: any = { statusCode: 200 };
  res.status = (code: number) => Object.assign(res, { statusCode: code });
  res.json = (body: unknown) => Object.assign(res, { body });
  return handler(req, res as Response).then(() => res);
}

const anomalyVertex = {
  id: 'arn:aws:khalifa:anomaly:111122223333:cloudtrail-anomaly/AI_INVOCATION_FIRST_USE/abc',
  label: 'CloudTrailAnomaly',
  properties: {
    anomaly_type: 'AI_INVOCATION_FIRST_USE',
    principal_arn: 'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1',
    account_id: '111122223333',
    event_count: 480,
    first_seen: '2026-11-24T08:00:00Z',
    last_seen: '2026-11-24T09:00:00Z',
    detail: 'models: anthropic.claude-3-sonnet',
    baseline_mean: 0,
    baseline_stddev: 0,
    baseline_days: 30,
    basis: 'baseline',
    source_updated_at: '2026-11-24T10:00:00Z',
  },
};

describe('GET /ai/invocation-anomalies', () => {
  beforeEach(async () => {
    jest.resetModules();
    listInvocationAnomalies.mockReset();
    lastCloudTrailAnomalyObservedAt.mockReset();
    route = await import('../routes/ai');
  });

  it('serves the baselines with an explicit invocation-log coverage statement', async () => {
    listInvocationAnomalies.mockResolvedValue([anomalyVertex]);
    lastCloudTrailAnomalyObservedAt.mockResolvedValue(
      new Date(Date.now() - 3_600_000).toISOString()
    );

    const res = await call(route.getInvocationAnomalies, { query: {} });

    expect(res.statusCode).toBe(200);
    expect(listInvocationAnomalies).toHaveBeenCalledWith(50);
    expect(res.body.anomalies).toEqual([
      {
        arn: anomalyVertex.id,
        anomalyType: 'AI_INVOCATION_FIRST_USE',
        principalArn: 'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1',
        accountId: '111122223333',
        eventCount: 480,
        firstSeen: '2026-11-24T08:00:00Z',
        lastSeen: '2026-11-24T09:00:00Z',
        detail: 'models: anthropic.claude-3-sonnet',
        baselineMean: 0,
        baselineDays: 30,
        deviation: null,
        observedAt: '2026-11-24T10:00:00Z',
      },
    ]);
    expect(res.body.coverage).toMatchObject({
      source: 'model-invocation-logs',
      windowDays: 7,
      baselineDays: 30,
      freshness: 'fresh',
    });
    expect(res.body.coverage.detail).toContain('model_invocation_logs_s3_uri');
    expect(res.body.coverage.detail).toContain('never "none happened"');
    expect(res.body.coverage.detail).toContain('prompt and response bodies');
  });

  it('reports unknown freshness when the analyzer has left no marker', async () => {
    listInvocationAnomalies.mockResolvedValue([]);
    lastCloudTrailAnomalyObservedAt.mockResolvedValue(null);

    const res = await call(route.getInvocationAnomalies, { query: { limit: '5' } });

    expect(res.statusCode).toBe(200);
    expect(listInvocationAnomalies).toHaveBeenCalledWith(5);
    expect(res.body.anomalies).toEqual([]);
    expect(res.body.coverage).toMatchObject({
      lastAnomalyObservedAt: null,
      freshness: 'unknown',
    });
  });

  it('rejects an out-of-range limit and answers 500 when the read fails', async () => {
    const badLimit = await call(route.getInvocationAnomalies, { query: { limit: '0' } });
    expect(badLimit.statusCode).toBe(400);

    listInvocationAnomalies.mockRejectedValue(new Error('nope'));
    lastCloudTrailAnomalyObservedAt.mockResolvedValue(null);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const res = await call(route.getInvocationAnomalies, { query: {} });

    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({
      code: 'INTERNAL_ERROR',
      message: 'Failed to list invocation anomalies',
    });
    error.mockRestore();
  });
});
