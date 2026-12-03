import { recordRuleQualitySnapshot, runOnce } from './run-once';
import type { RuleExecutionResult } from './types';

function createRunner(results: RuleExecutionResult[]) {
  return {
    initialize: jest.fn().mockResolvedValue(undefined),
    runAllRules: jest.fn().mockResolvedValue(results),
    shutdown: jest.fn().mockResolvedValue(undefined),
  };
}

const noQuality = async () => 0;

describe('runOnce', () => {
  it('returns an aggregate summary and closes the runner', async () => {
    const runner = createRunner([
      {
        ruleId: 'RULE-001',
        executionTime: 10,
        matches: [],
        issuesCreated: 2,
        issuesResolved: 1,
      },
      {
        ruleId: 'RULE-002',
        executionTime: 20,
        matches: [],
        issuesCreated: 3,
        issuesResolved: 4,
      },
    ]);

    await expect(
      runOnce(
        'neptune:8182',
        () => runner,
        async () => 7
      )
    ).resolves.toEqual({
      rulesRun: 2,
      issuesCreated: 5,
      issuesResolved: 5,
      qualityRules: 7,
    });
    expect(runner.initialize).toHaveBeenCalledTimes(1);
    expect(runner.shutdown).toHaveBeenCalledTimes(1);
  });

  it('fails the job when a rule reports an error and still closes the runner', async () => {
    const runner = createRunner([
      {
        ruleId: 'RULE-001',
        executionTime: 10,
        matches: [],
        issuesCreated: 0,
        issuesResolved: 0,
        errors: ['query failed'],
      },
    ]);

    await expect(runOnce('neptune:8182', () => runner, noQuality)).rejects.toThrow(
      'Risk assessment failed: RULE-001: query failed'
    );
    expect(runner.shutdown).toHaveBeenCalledTimes(1);
  });

  it('closes the runner when initialization fails', async () => {
    const runner = createRunner([]);
    runner.initialize.mockRejectedValue(new Error('connection failed'));

    await expect(runOnce('neptune:8182', () => runner, noQuality)).rejects.toThrow(
      'connection failed'
    );
    expect(runner.shutdown).toHaveBeenCalledTimes(1);
  });

  it('reports a failed snapshot without failing the assessment', async () => {
    const runner = createRunner([]);
    const error = jest.spyOn(console, 'error').mockImplementation(() => {});

    try {
      await expect(
        runOnce('neptune:8182', () => runner, jest.fn().mockRejectedValue(new Error('denied')))
      ).resolves.toEqual({
        rulesRun: 0,
        issuesCreated: 0,
        issuesResolved: 0,
        qualityRules: 0,
      });
      expect(error).toHaveBeenCalledWith('Rule quality snapshot failed:', expect.any(Error));
    } finally {
      error.mockRestore();
    }
  });

  it('rejects an empty Neptune endpoint before creating a runner', async () => {
    const createRunner = jest.fn();

    await expect(runOnce(' ', createRunner, noQuality)).rejects.toThrow(
      'NEPTUNE_ENDPOINT is required'
    );
    expect(createRunner).not.toHaveBeenCalled();
  });

  it('records one quality row per rule with the snapshot time', async () => {
    const record = jest.fn().mockResolvedValue(undefined);

    const rows = await recordRuleQualitySnapshot({
      issueStore: {
        getRuleStatusCounts: jest.fn().mockResolvedValue({
          'RULE-002': { open: 3, suppressed: 1, resolved: 19 },
        }),
      },
      qualityStore: { record },
      now: () => new Date('2026-11-01T00:00:00Z'),
    });

    expect(rows).toBe(1);
    expect(record).toHaveBeenCalledWith(
      expect.objectContaining({
        ruleId: 'RULE-002',
        verdict: 'reliable',
        evaluatedAt: '2026-11-01T00:00:00.000Z',
      })
    );
  });
});
