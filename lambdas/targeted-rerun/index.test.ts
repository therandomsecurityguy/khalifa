import {
  DEFAULT_TARGETED_RERUN_MIN_INTERVAL_SECONDS,
  TARGETED_RERUN_MAX_FINDINGS,
  parseTargetedMessage,
  runTargetedRerun,
  targetedRerunMinIntervalSeconds,
  type RuleRunSummary,
} from './index';

const environment = {
  AWS_REGION: 'us-west-2',
  NEPTUNE_ENDPOINT: 'cluster:8182',
  TARGETED_RERUN_QUEUE_URL:
    'https://sqs.us-west-2.amazonaws.com/111122223333/khalifa-targeted-rerun.fifo',
  TARGETED_RERUN_MIN_INTERVAL_SECONDS: '300',
};

const targetedBody = (overrides: Record<string, unknown> = {}) => ({
  source: 'detection-ingress',
  ruleIds: ['RULE-018'],
  findingIds: ['arn:aws:securityhub:us-west-2:111122223333:finding/finding-1'],
  resourceIds: ['arn:aws:ec2:us-west-2:111122223333:instance/i-1'],
  ...overrides,
});

describe('targetedRerunMinIntervalSeconds', () => {
  it('defaults to five minutes and validates bounds', () => {
    expect(targetedRerunMinIntervalSeconds({})).toBe(DEFAULT_TARGETED_RERUN_MIN_INTERVAL_SECONDS);
    expect(targetedRerunMinIntervalSeconds({ TARGETED_RERUN_MIN_INTERVAL_SECONDS: '0' })).toBe(0);
    expect(() =>
      targetedRerunMinIntervalSeconds({ TARGETED_RERUN_MIN_INTERVAL_SECONDS: 'x' })
    ).toThrow('TARGETED_RERUN_MIN_INTERVAL_SECONDS must be an integer between 0 and 86400');
    expect(() =>
      targetedRerunMinIntervalSeconds({ TARGETED_RERUN_MIN_INTERVAL_SECONDS: '90000' })
    ).toThrow('between 0 and 86400');
  });
});

describe('parseTargetedMessage', () => {
  it('accepts a well-formed message and deduplicates rule ids', () => {
    expect(
      parseTargetedMessage(JSON.stringify(targetedBody({ ruleIds: ['RULE-018', 'RULE-018'] })))
    ).toEqual({ status: 'valid', ruleIds: ['RULE-018'] });
  });

  it.each([
    [undefined, 'invalid-body'],
    ['not json', 'invalid-json'],
    ['[]', 'invalid-message'],
    [JSON.stringify(targetedBody({ source: 'other' })), 'unsupported-source'],
    [JSON.stringify(targetedBody({ ruleIds: [] })), 'invalid-rule-ids'],
    [JSON.stringify(targetedBody({ ruleIds: ['RULE-18'] })), 'invalid-rule-ids'],
    [JSON.stringify(targetedBody({ ruleIds: Array(11).fill('RULE-018') })), 'invalid-rule-ids'],
    [JSON.stringify(targetedBody({ findingIds: [42] })), 'invalid-finding-ids'],
    [
      JSON.stringify(
        targetedBody({ findingIds: Array(TARGETED_RERUN_MAX_FINDINGS + 1).fill('f') })
      ),
      'invalid-finding-ids',
    ],
    [
      JSON.stringify(targetedBody({ resourceIds: Array(51).fill('arn:aws:s3:::b') })),
      'invalid-resource-ids',
    ],
  ])('rejects a malformed message', (body, reason) => {
    const parsed = parseTargetedMessage(body as string | undefined);
    expect(parsed.status).toBe('rejected');
    if (parsed.status === 'rejected') expect(parsed.reason).toBe(reason);
  });
});

// Serves scripted receive batches, then aborts the loop so the test ends.
function sqsWithBatches(
  batches: { Messages?: Record<string, unknown>[] }[],
  controller: AbortController
) {
  const sent: { command: string; input: Record<string, unknown> }[] = [];
  return {
    sent,
    send: jest.fn(
      async (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
        if (command.constructor.name === 'ReceiveMessageCommand') {
          const batch = batches.shift();
          if (!batch) {
            controller.abort();
            return { Messages: [] };
          }
          return batch;
        }
        sent.push({ command: command.constructor.name, input: command.input });
        return {};
      }
    ),
  };
}

function fakeRunner() {
  return {
    initialize: jest.fn().mockResolvedValue(undefined),
    runRules: jest.fn(async (ruleIds: string[]): Promise<RuleRunSummary[]> =>
      ruleIds.map((ruleId) => ({
        ruleId,
        issuesCreated: 1,
        issuesResolved: 0,
      }))
    ),
    shutdown: jest.fn().mockResolvedValue(undefined),
  };
}

const message = (id: string, body: unknown) => ({
  ReceiptHandle: `handle-${id}`,
  MessageId: id,
  Body: JSON.stringify(body),
});

describe('runTargetedRerun', () => {
  it('runs the named rules once per batch and deletes their messages', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [
        {
          Messages: [
            message('1', targetedBody()),
            message('2', targetedBody({ ruleIds: ['RULE-018'] })),
          ],
        },
      ],
      controller
    );
    const runner = fakeRunner();

    const result = await runTargetedRerun(environment, {
      sqsClient: sqs as never,
      createRunner: () => runner,
      signal: controller.signal,
    });

    expect(runner.initialize).toHaveBeenCalledTimes(1);
    expect(runner.shutdown).toHaveBeenCalledTimes(1);
    expect(runner.runRules).toHaveBeenCalledWith(['RULE-018']);
    expect(result).toMatchObject({
      messages: 2,
      runs: 1,
      rulesRun: 1,
      triggered: 2,
      noop: 0,
      rejected: 0,
      skipped: 0,
      redelivered: 0,
      issuesCreated: 1,
    });
    const deletes = sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand');
    expect(deletes).toHaveLength(2);
  });

  it('counts and deletes malformed and no-op messages without running', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [
        {
          Messages: [
            { ReceiptHandle: 'handle-bad', Body: '{not json' },
            message('unknown', targetedBody({ ruleIds: ['RULE-999'] })),
          ],
        },
      ],
      controller
    );
    const runner = fakeRunner();

    const result = await runTargetedRerun(environment, {
      sqsClient: sqs as never,
      createRunner: () => runner,
      signal: controller.signal,
    });

    expect(runner.runRules).not.toHaveBeenCalled();
    expect(result).toMatchObject({
      messages: 2,
      rejected: 1,
      unknownRules: 1,
      noop: 1,
      runs: 0,
    });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(2);
  });

  it('skips rules disabled by configuration and treats their messages as no-ops', async () => {
    const engine = await import('@khalifa/risk-engine');
    const original = engine.getRuleById;
    const spy = jest.spyOn(engine, 'getRuleById').mockImplementation((id: string) => {
      const rule = original(id);
      return rule && id === 'RULE-018' ? { ...rule, enabled: false } : rule;
    });
    try {
      const controller = new AbortController();
      const sqs = sqsWithBatches([{ Messages: [message('1', targetedBody())] }], controller);
      const runner = fakeRunner();

      const result = await runTargetedRerun(environment, {
        sqsClient: sqs as never,
        createRunner: () => runner,
        signal: controller.signal,
      });

      expect(runner.runRules).not.toHaveBeenCalled();
      expect(result).toMatchObject({ disabledRules: 1, noop: 1, runs: 0 });
    } finally {
      spy.mockRestore();
    }
  });

  it('leaves messages for redelivery inside the minimum interval and runs them later', async () => {
    const controller = new AbortController();
    // The third batch re-serves the second message, as SQS redelivery would.
    const sqs = sqsWithBatches(
      [
        { Messages: [message('1', targetedBody())] },
        { Messages: [message('2', targetedBody())] },
        { Messages: [message('2', targetedBody())] },
      ],
      controller
    );
    const runner = fakeRunner();
    const clock = Date.parse('2026-11-29T12:00:00Z');
    const now = jest
      .fn()
      .mockReturnValueOnce(new Date(clock))
      .mockReturnValueOnce(new Date(clock + 60_000))
      .mockReturnValueOnce(new Date(clock + 400_000));

    const result = await runTargetedRerun(environment, {
      sqsClient: sqs as never,
      createRunner: () => runner,
      now,
      signal: controller.signal,
    });

    expect(runner.runRules).toHaveBeenCalledTimes(2);
    expect(result).toMatchObject({
      messages: 3,
      runs: 2,
      skipped: 1,
      triggered: 2,
      redelivered: 0,
    });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(2);
  });

  it('leaves messages for redelivery when the run fails or reports rule errors', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [{ Messages: [message('1', targetedBody())] }, { Messages: [message('2', targetedBody())] }],
      controller
    );
    const runner = fakeRunner();
    runner.runRules.mockRejectedValueOnce(new Error('Neptune unavailable')).mockResolvedValueOnce([
      {
        ruleId: 'RULE-018',
        issuesCreated: 0,
        issuesResolved: 0,
        errors: ['boom'],
      },
    ]);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runTargetedRerun(environment, {
      sqsClient: sqs as never,
      createRunner: () => runner,
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ messages: 2, runs: 0, redelivered: 2, triggered: 0 });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(0);
  });

  it('redelivers a runnable message that has no receipt handle', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [{ Messages: [{ MessageId: '1', Body: JSON.stringify(targetedBody()) }] }],
      controller
    );

    const result = await runTargetedRerun(environment, {
      sqsClient: sqs as never,
      createRunner: fakeRunner,
      signal: controller.signal,
    });

    expect(result).toMatchObject({ runs: 1, triggered: 0, redelivered: 1 });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(0);
  });

  it('requires its configuration', async () => {
    await expect(runTargetedRerun({}, {})).rejects.toThrow('TARGETED_RERUN_QUEUE_URL is required');
    await expect(
      runTargetedRerun({ TARGETED_RERUN_QUEUE_URL: environment.TARGETED_RERUN_QUEUE_URL }, {})
    ).rejects.toThrow('NEPTUNE_ENDPOINT is required');
  });
});
