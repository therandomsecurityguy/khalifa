import {
  DEACTIVATE_ACCESS_KEY_ACTION,
  MAX_GLOBAL_PER_DAY,
  MAX_PER_ACCOUNT_PER_DAY,
  executeAccessKeyDeactivation,
  liveChecks,
  parseAccessKeyArn,
  runResponseExecutor,
  verifyAccessKeyProposal,
  type AccessKeyTarget,
  type LiveAccessKey,
  type LiveKeyUsage,
  type VerifiableProposal,
} from './index';

const ACCOUNT = '111122223333';
const KEY_ID = 'AKIAEXAMPLE123456789';
const KEY_ARN = `arn:aws:iam::${ACCOUNT}:user/deploy/access-key/${KEY_ID}`;
const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/deploy`;
const TARGET: AccessKeyTarget = { accountId: ACCOUNT, userName: 'deploy', accessKeyId: KEY_ID };

const environment = {
  AWS_REGION: 'us-west-2',
  NEPTUNE_ENDPOINT: 'cluster:8182',
  RESPONSE_PROPOSALS_TABLE: 'khalifa-response-proposals',
  RESPONSE_EXECUTOR_MODE: 'verify',
};

const liveEnvironment = {
  ...environment,
  RESPONSE_EXECUTOR_ROLE_NAME: 'SecurityGraphResponseExecutorRole',
  EXECUTOR_EXTERNAL_ID: 'executor-external-id-0123456789',
};

const executeEnvironment = {
  ...liveEnvironment,
  RESPONSE_EXECUTOR_MODE: 'execute',
  ISSUES_TOPIC_ARN: 'arn:aws:sns:us-west-2:111122223333:khalifa-issues',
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

// A scripted member-account IAM surface: the list answers differ before and
// after the mutation, so the post-verify matrix is testable.
function fakeIam(script: {
  before?: LiveAccessKey[];
  usage?: LiveKeyUsage;
  updateError?: Error;
  after?: LiveAccessKey[] | Error;
  listBeforeError?: Error;
}) {
  let listCalls = 0;
  const updates: Array<[string, string]> = [];
  const client = {
    async listAccessKeys(): Promise<LiveAccessKey[]> {
      listCalls += 1;
      if (listCalls === 1) {
        if (script.listBeforeError) throw script.listBeforeError;
        return (
          script.before ?? [
            { accessKeyId: KEY_ID, status: 'Active' },
            // A second Active key, so the last-active-key guard does not trip
            // in the happy-path fixtures.
            { accessKeyId: 'AKIAOTHER0000000000', status: 'Active' },
          ]
        );
      }
      if (script.after instanceof Error) throw script.after;
      return script.after ?? [{ accessKeyId: KEY_ID, status: 'Inactive' }];
    },
    async getAccessKeyLastUsed(): Promise<LiveKeyUsage> {
      return script.usage ?? { userName: 'deploy' };
    },
    async updateAccessKeyInactive(userName: string, accessKeyId: string): Promise<void> {
      if (script.updateError) throw script.updateError;
      updates.push([userName, accessKeyId]);
    },
  };
  return { client, updates };
}

function fakeAssume(client: ReturnType<typeof fakeIam>['client'], accountId?: string) {
  return jest.fn(async (target: AccessKeyTarget) => ({
    accountId: accountId ?? target.accountId,
    iam: client,
  }));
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

describe('verifyAccessKeyProposal (graph fallback)', () => {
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
      proposal({ target: { accountId: '999988887777', resourceArn: KEY_ARN, params: {} } }),
      {},
      'does not match the key ARN',
    ],
    ['a missing key', proposal(), { keyStatus: [] }, 'not in the graph'],
    ['an already-Inactive key', proposal(), { keyStatus: ['Inactive'] }, 'not Active'],
    ['a missing user_arn', proposal(), { userArn: [] }, 'no recorded owning user'],
    ['a missing user vertex', proposal(), { userCount: [0] }, 'owning user is not in the graph'],
    ['a last-active key', proposal(), { activeCount: [1] }, 'only Active key'],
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

  it('throws (for retry) on invalid query results rather than guessing', async () => {
    await expect(
      verifyAccessKeyProposal(
        proposal(),
        graphQuery({ keyStatus: ['Active', 'Active'] as string[] })
      )
    ).rejects.toThrow('multiple key status');
    await expect(
      verifyAccessKeyProposal(proposal(), graphQuery({ activeCount: [] }))
    ).rejects.toThrow('invalid count');
    await expect(
      verifyAccessKeyProposal(proposal(), async () => {
        throw new Error('Neptune unavailable');
      })
    ).rejects.toThrow('Neptune unavailable');
  });
});

describe('liveChecks', () => {
  it('verifies ready and snapshots the live state', async () => {
    const { client } = fakeIam({
      before: [
        { accessKeyId: KEY_ID, status: 'Active' },
        { accessKeyId: 'AKIAOTHER0000000000', status: 'Active' },
      ],
      usage: {
        userName: 'deploy',
        lastUsedAt: '2026-11-20T00:00:00.000Z',
        serviceName: 's3',
        region: 'us-west-2',
      },
    });
    await expect(liveChecks(client, TARGET, {})).resolves.toEqual({
      outcome: 'ready',
      reasons: [],
      snapshot: {
        statusBefore: 'Active',
        lastUsedAt: '2026-11-20T00:00:00.000Z',
        lastUsedService: 's3',
        lastUsedRegion: 'us-west-2',
      },
    });
  });

  it.each([
    ['a missing key', { before: [] }, {}, 'does not exist for user'],
    [
      'an Inactive key',
      { before: [{ accessKeyId: KEY_ID, status: 'Inactive' }] },
      {},
      'not Active',
    ],
    [
      'a key tied to a different user',
      { usage: { userName: 'someone-else' } },
      {},
      'belongs to someone-else',
    ],
    [
      'a last-active key',
      { before: [{ accessKeyId: KEY_ID, status: 'Active' }] },
      {},
      'only Active key',
    ],
  ])('blocks %s', async (_name, script, params, reason) => {
    const { client } = fakeIam(script);
    const check = await liveChecks(client, TARGET, params as Record<string, string>);
    expect(check.outcome).toBe('blocked');
    expect(check.reasons.join('; ')).toContain(reason);
  });

  it('allows the last active key with the explicit override', async () => {
    const { client } = fakeIam({});
    await expect(liveChecks(client, TARGET, { allowLastActiveKey: 'true' })).resolves.toMatchObject(
      { outcome: 'ready' }
    );
  });

  it('throws on read failures (for retry), never writing a verdict', async () => {
    const { client } = fakeIam({ listBeforeError: new Error('throttled') });
    await expect(liveChecks(client, TARGET, {})).rejects.toThrow('throttled');
  });
});

describe('executeAccessKeyDeactivation', () => {
  const now = new Date('2026-11-30T10:00:00Z');

  it('mutates exactly one key and post-verifies the outcome', async () => {
    const { client, updates } = fakeIam({});
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome).toMatchObject({
      finalStatus: 'succeeded',
      alertOutcome: 'succeeded',
      result: { statusAfter: 'Inactive', verified: true, accessKeyId: KEY_ID },
    });
    expect(outcome.rollbackNote).toContain('Re-activate with iam:UpdateAccessKey Status=Active');
    expect(updates).toEqual([['deploy', KEY_ID]]);
  });

  it('refuses a blocked freshness check without calling the mutation', async () => {
    const { client, updates } = fakeIam({
      before: [{ accessKeyId: KEY_ID, status: 'Inactive' }],
    });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome.finalStatus).toBe('failed');
    expect(outcome.alertReason).toContain('not Active');
    expect(updates).toHaveLength(0);
  });

  it('records a mutation error as failed, with the reason', async () => {
    const { client } = fakeIam({ updateError: new Error('AccessDenied') });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome).toMatchObject({ finalStatus: 'failed' });
    expect(outcome.alertReason).toContain('mutation call failed');
    expect(outcome.result).toMatchObject({ verified: false });
  });

  it('records a still-Active key after the mutation as failed', async () => {
    const { client } = fakeIam({ after: [{ accessKeyId: KEY_ID, status: 'Active' }] });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome.finalStatus).toBe('failed');
    expect(outcome.alertReason).toBe('mutation did not take effect');
  });

  it('records a vanished key after the mutation as failed', async () => {
    const { client } = fakeIam({ after: [] });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome.finalStatus).toBe('failed');
    expect(outcome.alertReason).toBe('key no longer exists after the mutation');
  });

  it('is honest about an acknowledged mutation with an unreadable verification', async () => {
    const { client } = fakeIam({ after: new Error('throttled') });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome).toMatchObject({
      finalStatus: 'succeeded',
      alertOutcome: 'executed-unverified',
      result: { statusAfter: 'unknown', verified: 'unavailable' },
    });
  });

  it('records a freshness read failure as failed, before any mutation', async () => {
    const { client, updates } = fakeIam({ listBeforeError: new Error('throttled') });
    const outcome = await executeAccessKeyDeactivation(client, TARGET, {}, now);
    expect(outcome.finalStatus).toBe('failed');
    expect(outcome.alertReason).toContain('freshness check failed');
    expect(updates).toHaveLength(0);
  });
});

// Serves scripted scan pages across polls, then aborts the loop so the test ends.
function dynamoWithScans(
  pages: { Items?: Record<string, unknown>[]; LastEvaluatedKey?: Record<string, unknown> }[],
  controller: AbortController,
  options: { failClaim?: boolean; failFinish?: boolean; failVerifyWrite?: boolean } = {}
) {
  const updates: { expression: string; input: Record<string, unknown> }[] = [];
  const conditional = () => {
    const error = new Error('conditional');
    error.name = 'ConditionalCheckFailedException';
    return error;
  };
  return {
    updates,
    send: jest.fn(
      async (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
        if (command.constructor.name === 'ScanCommand') {
          const page = pages.shift();
          if (!page) {
            controller.abort();
            return { Items: [] };
          }
          return page;
        }
        const expression = String(command.input.UpdateExpression);
        updates.push({ expression, input: command.input });
        if (options.failClaim && expression.startsWith('SET #status = :executing')) {
          throw conditional();
        }
        if (options.failFinish && expression.includes('#status = :final')) {
          throw conditional();
        }
        if (options.failVerifyWrite && expression.startsWith('SET verifiedAt')) {
          throw conditional();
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

const claimUpdates = (dynamo: {
  updates: { expression: string; input: Record<string, unknown> }[];
}) => dynamo.updates.filter((update) => update.expression.startsWith('SET #status = :executing'));
const finishUpdates = (dynamo: {
  updates: { expression: string; input: Record<string, unknown> }[];
}) => dynamo.updates.filter((update) => update.expression.includes('#status = :final'));
const verifyUpdates = (dynamo: {
  updates: { expression: string; input: Record<string, unknown> }[];
}) => dynamo.updates.filter((update) => update.expression.startsWith('SET verifiedAt'));

describe('runResponseExecutor (verify mode)', () => {
  const now = () => new Date('2026-11-30T10:00:00Z');

  it('verifies approved, unexpired, unverified proposals once with graph checks', async () => {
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

    expect(result).toMatchObject({ candidates: 1, verified: 1, ready: 1, failures: 0 });
    expect(verifyUpdates(dynamo)).toHaveLength(1);
    const values = verifyUpdates(dynamo)[0].input.ExpressionAttributeValues as Record<
      string,
      unknown
    >;
    expect(values[':verification']).toMatchObject({ outcome: 'ready', source: 'graph' });
  });

  it('uses live checks and records a live verdict when the member role is configured', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const { client, updates } = fakeIam({});

    const result = await runResponseExecutor(liveEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ verified: 1, ready: 1, failures: 0 });
    const values = verifyUpdates(dynamo)[0].input.ExpressionAttributeValues as Record<
      string,
      unknown
    >;
    expect(values[':verification']).toMatchObject({ outcome: 'ready', source: 'live' });
    // The safety review's dry-run requirement, pinned explicitly: verify mode
    // mutates nothing, and the recording IAM fake saw no update call.
    expect(updates).toHaveLength(0);
  });

  it('retries (no verdict) when the member role cannot be assumed', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runResponseExecutor(liveEnvironment, {
      docClient: dynamo as never,
      assumeRole: jest.fn().mockRejectedValue(new Error('AccessDenied')),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ verified: 0, failures: 1 });
    expect(verifyUpdates(dynamo)).toHaveLength(0);
  });

  it('blocks a live verdict on an account/ARN mismatch', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans(
      [
        {
          Items: [
            storedProposal({
              target: { accountId: '999988887777', resourceArn: KEY_ARN, params: {} },
            }),
          ],
        },
      ],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(liveEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ verified: 1, blocked: 1 });
    const values = verifyUpdates(dynamo)[0].input.ExpressionAttributeValues as Record<
      string,
      unknown
    >;
    expect(values[':verification']).toMatchObject({
      outcome: 'blocked',
      source: 'live',
      reasons: ['target.accountId does not match the key ARN'],
    });
  });

  it('skips a proposal another worker verified first', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller, {
      failVerifyWrite: true,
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

  it('is a no-op in off mode and rejects an unknown mode', async () => {
    const off = await runResponseExecutor({ ...environment, RESPONSE_EXECUTOR_MODE: 'off' }, {});
    expect(off).toEqual({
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
    });

    await expect(
      runResponseExecutor({ ...environment, RESPONSE_EXECUTOR_MODE: 'bogus' }, {})
    ).rejects.toThrow("RESPONSE_EXECUTOR_MODE must be 'off', 'verify', or 'execute'");
  });
});

describe('runResponseExecutor (execute mode)', () => {
  const now = () => new Date('2026-11-30T10:00:00Z');

  it('claims, executes, post-verifies, records the result and rollback note, and alerts', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const { client, updates: iamUpdates } = fakeIam({});
    const alert = jest.fn().mockResolvedValue(undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert,
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, succeeded: 1, failed: 0, failures: 0 });
    expect(iamUpdates).toEqual([['deploy', KEY_ID]]);

    const claims = claimUpdates(dynamo);
    expect(claims).toHaveLength(1);
    expect(claims[0].input.ConditionExpression).toBe('#status = :approved AND #expiresAt > :now');

    const finishes = finishUpdates(dynamo);
    expect(finishes).toHaveLength(1);
    const values = finishes[0].input.ExpressionAttributeValues as Record<string, unknown>;
    expect(values[':final']).toBe('succeeded');
    expect(values[':result']).toMatchObject({ statusAfter: 'Inactive', verified: true });
    expect(String(values[':rollback'])).toContain('Re-activate');

    expect(alert).toHaveBeenCalledWith(
      expect.objectContaining({
        proposalId: '01JCXW0S5V7M8Q9R0T1Y2Z3A4B',
        accountId: ACCOUNT,
        outcome: 'succeeded',
      })
    );
  });

  it('executes a proposal that already carries a verification (verdicts never gate execution)', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans(
      [{ Items: [storedProposal({ verifiedAt: '2026-11-30T09:00:00.000Z' })] }],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn().mockResolvedValue(undefined),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, succeeded: 1 });
  });

  it('enforces the global and per-account caps without touching claims', async () => {
    const controller = new AbortController();
    const succeeded = Array.from({ length: MAX_GLOBAL_PER_DAY }, (_value, index) => ({
      id: `01JCXW0S5V7M8Q9R0T1Y2Z3A${String(index).padStart(2, '0')}`,
      action: DEACTIVATE_ACCESS_KEY_ACTION,
      status: 'succeeded',
      expiresAt: '2026-12-02T10:00:00.000Z',
      executedAt: '2026-11-30T06:00:00.000Z',
      target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
    }));
    const dynamo = dynamoWithScans(
      [{ Items: [...succeeded, storedProposal({ id: '01JCXW0S5V7M8Q9R0T1Y2Z3A99' })] }],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn().mockResolvedValue(undefined),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 0, capSkipped: 1 });
    expect(claimUpdates(dynamo)).toHaveLength(0);
  });

  it('enforces the per-account cap independently of the global one', async () => {
    const controller = new AbortController();
    const perAccount = Array.from({ length: MAX_PER_ACCOUNT_PER_DAY }, (_value, index) => ({
      id: `01JCXW0S5V7M8Q9R0T1Y2Z3B${String(index).padStart(2, '0')}`,
      action: DEACTIVATE_ACCESS_KEY_ACTION,
      status: 'succeeded',
      expiresAt: '2026-12-02T10:00:00.000Z',
      executedAt: '2026-11-30T06:00:00.000Z',
      target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
    }));
    const dynamo = dynamoWithScans(
      [{ Items: [...perAccount, storedProposal({ id: '01JCXW0S5V7M8Q9R0T1Y2Z3A99' })] }],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn().mockResolvedValue(undefined),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 0, capSkipped: 1 });
  });

  it('ignores succeeded executions older than the trailing window', async () => {
    const controller = new AbortController();
    const stale = Array.from({ length: MAX_GLOBAL_PER_DAY }, (_value, index) => ({
      id: `01JCXW0S5V7M8Q9R0T1Y2Z3C${String(index).padStart(2, '0')}`,
      action: DEACTIVATE_ACCESS_KEY_ACTION,
      status: 'succeeded',
      expiresAt: '2026-12-02T10:00:00.000Z',
      executedAt: '2026-11-25T06:00:00.000Z',
      target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
    }));
    const dynamo = dynamoWithScans(
      [{ Items: [...stale, storedProposal({ id: '01JCXW0S5V7M8Q9R0T1Y2Z3A99' })] }],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn().mockResolvedValue(undefined),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, succeeded: 1, capSkipped: 0 });
  });

  it('skips a claim lost to another worker', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller, {
      failClaim: true,
    });
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn(),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 0, skipped: 1 });
  });

  it('records a failed outcome and alerts when the member role cannot be assumed', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const alert = jest.fn().mockResolvedValue(undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: jest.fn().mockRejectedValue(new Error('AccessDenied')),
      alert,
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, failed: 1, succeeded: 0 });
    const values = finishUpdates(dynamo)[0].input.ExpressionAttributeValues as Record<
      string,
      unknown
    >;
    expect(values[':final']).toBe('failed');
    expect(String((values[':result'] as Record<string, unknown>).reason)).toContain(
      'execution setup failed'
    );
    expect(alert).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'failed' }));
  });

  it('fails closed on an assumed-identity account mismatch', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const { client, updates: iamUpdates } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client, '999988887777'),
      alert: jest.fn().mockResolvedValue(undefined),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, failed: 1 });
    expect(iamUpdates).toHaveLength(0);
  });

  it('alerts the executed-unverified outcome distinctly', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const { client } = fakeIam({ after: new Error('throttled') });
    const alert = jest.fn().mockResolvedValue(undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert,
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ succeeded: 1 });
    expect(alert).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'executed-unverified' }));
  });

  it('counts alert failures without losing the terminal write', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller);
    const { client } = fakeIam({});
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn().mockRejectedValue(new Error('SNS down')),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ succeeded: 1, alertFailures: 1 });
    expect(finishUpdates(dynamo)).toHaveLength(1);
  });

  it('paginates the scan so caps see every page', async () => {
    const controller = new AbortController();
    const page1 = Array.from({ length: MAX_PER_ACCOUNT_PER_DAY }, (_value, index) => ({
      id: `01JCXW0S5V7M8Q9R0T1Y2Z3D${String(index).padStart(2, '0')}`,
      action: DEACTIVATE_ACCESS_KEY_ACTION,
      status: 'succeeded',
      expiresAt: '2026-12-02T10:00:00.000Z',
      executedAt: '2026-11-30T06:00:00.000Z',
      target: { accountId: ACCOUNT, resourceArn: KEY_ARN, params: {} },
    }));
    const dynamo = dynamoWithScans(
      [
        { Items: page1, LastEvaluatedKey: { id: 'cursor' } },
        { Items: [storedProposal({ id: '01JCXW0S5V7M8Q9R0T1Y2Z3A99' })] },
      ],
      controller
    );
    const { client } = fakeIam({});

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert: jest.fn(),
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ capSkipped: 1, executions: 0 });
    expect(claimUpdates(dynamo)).toHaveLength(0);
  });

  it('fails a target/ARN mismatch in execute mode without touching IAM', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans(
      [
        {
          Items: [
            storedProposal({
              target: { accountId: '999988887777', resourceArn: KEY_ARN, params: {} },
            }),
          ],
        },
      ],
      controller
    );
    const { client, updates: iamUpdates } = fakeIam({});
    const alert = jest.fn().mockResolvedValue(undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert,
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    expect(result).toMatchObject({ executions: 1, failed: 1 });
    expect(iamUpdates).toHaveLength(0);
    const values = finishUpdates(dynamo)[0].input.ExpressionAttributeValues as Record<
      string,
      unknown
    >;
    expect(String((values[':result'] as Record<string, unknown>).reason)).toContain(
      'does not match the key ARN'
    );
    expect(alert).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'failed' }));
  });

  it('counts a terminal-write failure without losing the alert', async () => {
    const controller = new AbortController();
    const dynamo = dynamoWithScans([{ Items: [storedProposal()] }], controller, {
      failFinish: true,
    });
    const { client } = fakeIam({});
    const alert = jest.fn().mockResolvedValue(undefined);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runResponseExecutor(executeEnvironment, {
      docClient: dynamo as never,
      assumeRole: fakeAssume(client),
      alert,
      now,
      sleep: async () => {},
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toMatchObject({ succeeded: 1, failures: 1 });
    expect(alert).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'succeeded' }));
  });

  it('validates its configuration for execute mode', async () => {
    await expect(
      runResponseExecutor(
        { ...executeEnvironment, RESPONSE_EXECUTOR_ROLE_NAME: '', EXECUTOR_EXTERNAL_ID: '' },
        {}
      )
    ).rejects.toThrow('RESPONSE_EXECUTOR_ROLE_NAME is required in execute mode');
    await expect(
      runResponseExecutor({ ...executeEnvironment, EXECUTOR_EXTERNAL_ID: '' }, {})
    ).rejects.toThrow('EXECUTOR_EXTERNAL_ID is required in execute mode');
    await expect(
      runResponseExecutor({ ...executeEnvironment, ISSUES_TOPIC_ARN: '' }, {})
    ).rejects.toThrow('ISSUES_TOPIC_ARN is required in execute mode');
    await expect(
      runResponseExecutor({ ...executeEnvironment, RESPONSE_PROPOSALS_TABLE: '' }, {})
    ).rejects.toThrow('RESPONSE_PROPOSALS_TABLE is required');
    await expect(
      runResponseExecutor({ ...executeEnvironment, NEPTUNE_ENDPOINT: '' }, {})
    ).rejects.toThrow('NEPTUNE_ENDPOINT is required');
    await expect(
      runResponseExecutor({ ...executeEnvironment, RESPONSE_EXECUTOR_POLL_SECONDS: '0' }, {})
    ).rejects.toThrow('RESPONSE_EXECUTOR_POLL_SECONDS must be an integer between 1 and 3600');
    await expect(
      runResponseExecutor({ ...executeEnvironment, EXECUTOR_EXTERNAL_ID: 'short' }, {})
    ).rejects.toThrow('EXECUTOR_EXTERNAL_ID must be at least 16 characters');
  });
});
