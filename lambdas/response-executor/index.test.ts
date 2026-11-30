import {
  DEACTIVATE_ACCESS_KEY_ACTION,
  parseAccessKeyArn,
  runResponseExecutor,
  verifyAccessKeyProposal,
  type VerifiableProposal,
} from './index';

const ACCOUNT = '111122223333';
const KEY_ID = 'AKIAEXAMPLE123456789';
const KEY_ARN = `arn:aws:iam::${ACCOUNT}:user/deploy/access-key/${KEY_ID}`;
const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/deploy`;

const environment = {
  AWS_REGION: 'us-west-2',
  NEPTUNE_ENDPOINT: 'cluster:8182',
  RESPONSE_PROPOSALS_TABLE: 'khalifa-response-proposals',
  RESPONSE_EXECUTOR_MODE: 'verify',
};

function proposal(overrides: Partial<VerifiableProposal> = {}): VerifiableProposal {
  return {
    id: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B',
    action: DEACTIVATE_ACCESS_KEY_ACTION,
    status: 'approved',
    expiresAt: '2026-12-02T10:00:00.000Z',
    target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
    ...overrides,
  };
}

// Scripted graph answers selected by query shape.
function graphQuery(
  answers: {
    keyStatus?: string[];
    userArn?: string[];
    userCount?: number[];
    activeCount?: number[];
  },
  queries: string[] = []
): (gremlin: string) => Promise<unknown[]> {
  return async (gremlin: string) => {
    queries.push(gremlin);
    if (gremlin.includes("hasLabel('IamUser').count()")) return answers.userCount ?? [1];
    if (gremlin.includes('HAS_ACCESS_KEY')) return answers.activeCount ?? [2];
    if (gremlin.includes("values('user_arn')")) return answers.userArn ?? [USER_ARN];
    if (gremlin.includes("hasLabel('AccessKey')")) return answers.keyStatus ?? ['Active'];
    throw new Error(`unexpected query: ${gremlin}`);
  };
}

describe('parseAccessKeyArn', () => {
  it('parses the collector-shaped key ARN, paths included', () => {
    expect(parseAccessKeyArn(KEY_ARN)).toEqual({
      accountId: ACCOUNT,
      userName: 'deploy',
      accessKeyId: KEY_ID,
    });
    expect(
      parseAccessKeyArn(`arn:aws:iam::${ACCOUNT}:user/team/sub/deploy/access-key/${KEY_ID}`)
    ).toEqual({ accountId: ACCOUNT, userName: 'team/sub/deploy', accessKeyId: KEY_ID });
  });

  it('rejects anything that is not a key ARN', () => {
    expect(parseAccessKeyArn(`arn:aws:iam::${ACCOUNT}:user/deploy`)).toBeUndefined();
    expect(parseAccessKeyArn(`arn:aws:s3:::bucket`)).toBeUndefined();
    expect(parseAccessKeyArn('not-an-arn')).toBeUndefined();
  });
});

describe('verifyAccessKeyProposal', () => {
  const now = new Date('2026-11-30T10:00:00Z');

  it('verifies ready when every graph pre-check passes', async () => {
    const queries: string[] = [];
    const outcome = await verifyAccessKeyProposal(proposal(), graphQuery({}, queries), now);
    expect(outcome).toEqual({
      outcome: 'ready',
      reasons: [],
      source: 'graph',
      checkedAt: '2026-11-30T10:00:00.000Z',
    });
    // The key is looked up by its exact (escaped) id and the counts are scoped
    // to the owning user.
    expect(queries[0]).toContain("hasId('arn:aws:iam::111122223333:user/deploy/access-key/");
    expect(queries[3]).toContain("out('HAS_ACCESS_KEY')");
  });

  it.each([
    [
      'a malformed target',
      proposal({ target: { accountId: ACCOUNT, resourceArn: 'not-an-arn', params: {} } }),
      {},
      'not an IAM access-key ARN',
    ],
    [
      'an account mismatch',
      proposal({
        target: { accountId: '999988887777', resourceArn: KEY_ARN, params: {} },
      }),
      {},
      'does not match the key ARN',
    ],
    ['a missing key', proposal(), { keyStatus: [] }, 'not in the graph'],
    ['an already-Inactive key', proposal(), { keyStatus: ['Inactive'] }, 'not Active'],
    ['a missing user_arn', proposal(), { userArn: [] }, 'no recorded owning user'],
    ['a missing user vertex', proposal(), { userCount: [0] }, 'owning user is not in the graph'],
    ['a last-active key', proposal(), { activeCount: [1] }, 'only Active key'],
    [
      'a lone active key reported as zero others',
      proposal(),
      { activeCount: [0] },
      'only Active key',
    ],
  ])('blocks %s', async (_name, candidate, answers, reason) => {
    const outcome = await verifyAccessKeyProposal(candidate, graphQuery(answers), now);
    expect(outcome.outcome).toBe('blocked');
    expect(outcome.reasons.join('; ')).toContain(reason);
  });

  it('allows the last active key only with the explicit override', async () => {
    const outcome = await verifyAccessKeyProposal(
      proposal({
        target: {
          accountId: ACCOUNT,
          resourceArn: KEY_ARN,
          params: { allowLastActiveKey: 'true' },
        },
      }),
      graphQuery({ activeCount: [1] }),
      now
    );
    expect(outcome.outcome).toBe('ready');
  });

  it('does not run the last-active-key guard for an Inactive key', async () => {
    const queries: string[] = [];
    const outcome = await verifyAccessKeyProposal(
      proposal(),
      graphQuery({ keyStatus: ['Inactive'], activeCount: [1] }, queries),
      now
    );
    expect(outcome.outcome).toBe('blocked');
    expect(outcome.reasons).toEqual(['key status is Inactive, not Active']);
    expect(queries.some((query) => query.includes('HAS_ACCESS_KEY'))).toBe(false);
  });

  it('throws (for retry) on invalid query results rather than guessing', async () => {
    await expect(
      verifyAccessKeyProposal(
        proposal(),
        graphQuery({ keyStatus: ['Active', 'Active'] as string[] }),
        now
      )
    ).rejects.toThrow('multiple key status');
    await expect(
      verifyAccessKeyProposal(proposal(), graphQuery({ activeCount: [] }), now)
    ).rejects.toThrow('invalid count');
    await expect(
      verifyAccessKeyProposal(proposal(), async () => {
        throw new Error('Neptune unavailable');
      })
    ).rejects.toThrow('Neptune unavailable');
  });
});

// Serves scripted scan batches, then aborts the loop so the test ends.
function dynamoWithScans(
  batches: { Items?: Record<string, unknown>[] }[],
  controller: AbortController,
  options: { failUpdate?: boolean } = {}
) {
  const updates: Record<string, unknown>[] = [];
  return {
    updates,
    send: jest.fn(
      async (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
        if (command.constructor.name === 'ScanCommand') {
          const batch = batches.shift();
          if (!batch) {
            controller.abort();
            return { Items: [] };
          }
          return batch;
        }
        updates.push(command.input);
        if (options.failUpdate) {
          const error = new Error('conditional');
          error.name = 'ConditionalCheckFailedException';
          throw error;
        }
        return {};
      }
    ),
  };
}

const storedProposal = (overrides: Record<string, unknown> = {}) => ({
  id: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B',
  action: DEACTIVATE_ACCESS_KEY_ACTION,
  status: 'approved',
  expiresAt: '2026-12-02T10:00:00.000Z',
  target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
  ...overrides,
});

describe('runResponseExecutor (verify mode)', () => {
  const now = () => new Date('2026-11-30T10:00:00Z');

  it('verifies approved, unexpired, unverified proposals once and writes the verdict', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans(
      [
        {
          Items: [
            storedProposal(),
            storedProposal({ id: 'verified-already', verifiedAt: '2026-11-30T09:00:00.000Z' }),
            storedProposal({ id: 'denied', status: 'denied' }),
            storedProposal({ id: 'expired', expiresAt: '2026-11-01T00:00:00.000Z' }),
            storedProposal({ id: 'other-action', action: 'notify-owners' }),
          ],
        },
      ],
      controller
    );

    const result = await runResponseExecutor(environment, {
      docClient: dynamo as never,
      query: graphQuery({}),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({
      polls: 2,
      candidates: 1,
      verified: 1,
      ready: 1,
      blocked: 0,
      skipped: 0,
      failures: 0,
    });
    expect(dynamo.updates).toHaveLength(1);
    expect(dynamo.updates[0]).toMatchObject({
      TableName: 'khalifa-response-proposals',
      Key: { id: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B' },
      UpdateExpression: 'SET verifiedAt = :at, verification = :verification',
      ConditionExpression: 'attribute_not_exists(verifiedAt)',
    });
    expect(
      (dynamo.updates[0].ExpressionAttributeValues as Record<string, unknown>)[':verification']
    ).toMatchObject({ outcome: 'ready', source: 'graph' });
  });

  it('records a blocked verdict with its reasons', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);

    const result = await runResponseExecutor(environment, {
      docClient: dynamo as never,
      query: graphQuery({ keyStatus: ['Inactive'], activeCount: [1] }),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ verified: 1, ready: 0, blocked: 1 });
    expect(
      (dynamo.updates[0].ExpressionAttributeValues as Record<string, unknown>)[':verification']
    ).toMatchObject({ outcome: 'blocked', reasons: ['key status is Inactive, not Active'] });
  });

  it('skips a proposal another worker verified first', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller, {
      failUpdate: true,
    });

    const result = await runResponseExecutor(environment, {
      docClient: dynamo as never,
      query: graphQuery({}),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ verified: 0, skipped: 1, failures: 0 });
  });

  it('counts a failed graph read as a failure and writes nothing', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runResponseExecutor(environment, {
      docClient: dynamo as never,
      query: async () => {
        throw new Error('Neptune unavailable');
      },
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ verified: 0, failures: 1 });
    expect(dynamo.updates).toHaveLength(0);
  });

  it('falls back to empty Items when the scan response is bare and retries scan failures', async () => {
    const controller = new AbortController();
    let scans = 0;
    const dynamo = {
      updates: [] as unknown[],
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name !== 'ScanCommand') return {};
        scans += 1;
        if (scans === 1) throw new Error('throttled');
        controller.abort();
        return { Items: [] };
      }),
    };
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runResponseExecutor(environment, {
      docClient: dynamo as never,
      query: graphQuery({}),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ polls: 2, failures: 1, verified: 0 });
  });

  it('is a no-op in off mode and refuses execute until its own slice', async () => {
    const off = await runResponseExecutor({ ...environment, RESPONSE_EXECUTOR_MODE: 'off' }, {});
    expect(off).toEqual({
      polls: 0,
      candidates: 0,
      verified: 0,
      ready: 0,
      blocked: 0,
      skipped: 0,
      failures: 0,
    });

    await expect(
      runResponseExecutor({ ...environment, RESPONSE_EXECUTOR_MODE: 'execute' }, {})
    ).rejects.toThrow('execution ships in the reviewed 6b-2c slice');
  });

  it('validates its configuration', async () => {
    await expect(
      runResponseExecutor({ ...environment, RESPONSE_PROPOSALS_TABLE: '' }, {})
    ).rejects.toThrow('RESPONSE_PROPOSALS_TABLE is required');
    await expect(runResponseExecutor({ ...environment, NEPTUNE_ENDPOINT: '' }, {})).rejects.toThrow(
      'NEPTUNE_ENDPOINT is required'
    );
    await expect(
      runResponseExecutor({ ...environment, RESPONSE_EXECUTOR_POLL_SECONDS: '0' }, {})
    ).rejects.toThrow('RESPONSE_EXECUTOR_POLL_SECONDS must be an integer between 1 and 3600');
  });
});
