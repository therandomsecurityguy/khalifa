import {
  MAPPING_MAX_FINDINGS_PER_BATCH,
  MAPPING_MAX_RESOURCE_IDS_PER_BATCH,
  emptyMappingResult,
  extractFindingTarget,
  gremlinLiteral,
  mapSecurityHubFindings,
  securityHubFindings,
  type FindingMappingInput,
} from './mapping';

const target = (overrides: Partial<FindingMappingInput> = {}): FindingMappingInput => ({
  findingId: 'f-1',
  accountId: '111122223333',
  region: 'us-west-2',
  severity: 'HIGH',
  recordState: 'ACTIVE',
  resourceIds: ['arn:aws:ec2:us-west-2:111122223333:instance/i-1'],
  ...overrides,
});

function fakeClient(handler: (query: string) => string[] | undefined) {
  const queries: string[] = [];
  return {
    queries,
    client: {
      executeQuery: jest.fn(async (query: string) => {
        queries.push(query);
        const result = handler(query);
        if (result === undefined) throw new Error('Neptune unavailable');
        return result;
      }),
    },
  };
}

describe('gremlinLiteral', () => {
  it('escapes backslashes and single quotes', () => {
    expect(gremlinLiteral("a'b\\c")).toBe("'a\\'b\\\\c'");
    expect(gremlinLiteral('arn:aws:s3:::bucket/key')).toBe("'arn:aws:s3:::bucket/key'");
  });
});

describe('securityHubFindings', () => {
  it('returns the findings array of an envelope or nothing', () => {
    expect(securityHubFindings({ detail: { findings: [1, 2] } })).toEqual([1, 2]);
    expect(securityHubFindings({ detail: { findings: 'nope' } })).toEqual([]);
    expect(securityHubFindings({})).toEqual([]);
    expect(securityHubFindings(null)).toEqual([]);
  });
});

describe('extractFindingTarget', () => {
  it('reads the mapping fields of a validated finding', () => {
    expect(
      extractFindingTarget({
        Id: 'finding-1',
        AwsAccountId: '111122223333',
        Region: 'us-west-2',
        Severity: { Label: 'CRITICAL' },
        RecordState: 'ACTIVE',
        Workflow: { Status: 'NEW' },
        Resources: [{ Id: 'arn:aws:iam::111122223333:user/root' }],
      })
    ).toEqual({
      findingId: 'finding-1',
      accountId: '111122223333',
      region: 'us-west-2',
      severity: 'CRITICAL',
      recordState: 'ACTIVE',
      workflowStatus: 'NEW',
      resourceIds: ['arn:aws:iam::111122223333:user/root'],
    });
  });

  it('deduplicates resource ids and drops unusable ones', () => {
    expect(
      extractFindingTarget({
        Id: 'finding-1',
        AwsAccountId: '111122223333',
        Resources: [
          { Id: 'arn:aws:s3:::bucket' },
          { Id: 'arn:aws:s3:::bucket' },
          { Id: ' padded ' },
          { no: 'id' },
        ],
      })
    ).toMatchObject({ resourceIds: ['arn:aws:s3:::bucket'], region: undefined });
  });

  it('returns undefined without an id or account', () => {
    expect(extractFindingTarget({ AwsAccountId: '111122223333' })).toBeUndefined();
    expect(extractFindingTarget({ Id: 'finding-1' })).toBeUndefined();
    expect(extractFindingTarget('nope')).toBeUndefined();
  });
});

describe('mapSecurityHubFindings', () => {
  it('counts mapped, unmapped, exposed, and RULE-018 hint outcomes', async () => {
    const resourceA = 'arn:aws:ec2:us-west-2:111122223333:instance/i-1';
    const resourceB = 'arn:aws:ec2:us-west-2:111122223333:instance/i-2';
    const resourceC = 'arn:aws:ec2:us-west-2:111122223333:instance/i-3';
    const findingArn = 'arn:aws:securityhub:us-west-2:111122223333:finding/f-1';
    const { client, queries } = fakeClient((query) => {
      if (query.includes(':finding/')) return [findingArn];
      if (query.includes('is_internet_exposed')) return [resourceA, resourceC];
      return [resourceA, resourceC];
    });

    const outcome = await mapSecurityHubFindings(
      [
        target({ resourceIds: [resourceA, resourceB] }),
        target({ findingId: 'f-2', resourceIds: [resourceC] }),
      ],
      client
    );

    expect(outcome.counters).toEqual({
      findingsMapped: 2,
      findingsInGraph: 1,
      mappedResources: 2,
      unmappedResources: 1,
      exposedMappedResources: 2,
      rule018Hints: 2,
      skippedFindings: 0,
      failures: 0,
    });
    // Both findings hint, but only the one already collected is runnable.
    expect(outcome.runnable).toEqual([{ findingId: 'f-1', resourceIds: [resourceA] }]);
    // Existence, exposure, and finding-vertex lookups, in that order.
    expect(queries).toHaveLength(3);
    expect(queries[1]).toContain('is_internet_exposed');
  });

  it('only hints RULE-018 when severity, state, workflow, and exposure all hold', async () => {
    const resource = 'arn:aws:ec2:us-west-2:111122223333:instance/i-1';
    const { client } = fakeClient((query) => {
      if (query.includes(':finding/')) return [];
      return [resource];
    });

    const outcome = await mapSecurityHubFindings(
      [
        target({ findingId: 'low', severity: 'LOW' }),
        target({ findingId: 'archived', recordState: 'ARCHIVED' }),
        target({ findingId: 'suppressed', workflowStatus: 'SUPPRESSED' }),
        target({ findingId: 'resolved', workflowStatus: 'RESOLVED' }),
        target({ findingId: 'ok' }),
      ],
      client
    );

    expect(outcome.counters.rule018Hints).toBe(1);
    expect(outcome.counters.findingsMapped).toBe(5);
    expect(outcome.runnable).toEqual([]);
  });

  it('does not hint without an exposed primary resource', async () => {
    const resource = 'arn:aws:ec2:us-west-2:111122223333:instance/i-1';
    const { client } = fakeClient((query) => {
      if (query.includes('is_internet_exposed')) return [];
      return [resource];
    });

    const outcome = await mapSecurityHubFindings([target()], client);
    expect(outcome.counters.mappedResources).toBe(1);
    expect(outcome.counters.exposedMappedResources).toBe(0);
    expect(outcome.counters.rule018Hints).toBe(0);
  });

  it('caps the findings and resource ids it maps per batch', async () => {
    const many = Array.from({ length: MAPPING_MAX_FINDINGS_PER_BATCH + 1 }, (_value, index) =>
      target({ findingId: `f-${index}`, resourceIds: [`resource-${index}`], region: undefined })
    );
    const { client } = fakeClient(() => []);

    const outcome = await mapSecurityHubFindings(many, client);
    expect(outcome.counters.findingsMapped).toBe(MAPPING_MAX_FINDINGS_PER_BATCH);
    expect(outcome.counters.skippedFindings).toBe(1);
    expect(outcome.counters.unmappedResources).toBe(MAPPING_MAX_FINDINGS_PER_BATCH);

    const resourceHeavy = Array.from({ length: 3 }, (_value, findingIndex) =>
      target({
        findingId: `heavy-${findingIndex}`,
        region: undefined,
        resourceIds: Array.from({ length: 200 }, (_v, index) => `r-${findingIndex}-${index}`),
      })
    );
    const heavy = await mapSecurityHubFindings(resourceHeavy, client);
    expect(heavy.counters.findingsMapped).toBe(2);
    expect(heavy.counters.skippedFindings).toBe(1);
    expect(heavy.counters.unmappedResources).toBe(400);
    expect(MAPPING_MAX_RESOURCE_IDS_PER_BATCH).toBe(500);
  });

  it('skips findings with unescapable resource ids', async () => {
    const { client, queries } = fakeClient(() => []);
    const outcome = await mapSecurityHubFindings(
      [target({ findingId: 'bad', resourceIds: ['bad\u0001id'] }), target({ findingId: 'good' })],
      client
    );

    expect(outcome.counters.skippedFindings).toBe(1);
    expect(outcome.counters.findingsMapped).toBe(1);
    expect(queries.join(' ')).not.toContain('bad');
  });

  it('escapes quotes in the literal it queries with', async () => {
    const { client, queries } = fakeClient(() => []);
    await mapSecurityHubFindings(
      [target({ resourceIds: ["arn:aws:s3:::bucket/o'brien"] })],
      client
    );

    expect(queries.some((query) => query.includes("o\\'brien"))).toBe(true);
  });

  it('chunks lookups so no query carries more than fifty ids', async () => {
    const findings = Array.from({ length: 60 }, (_value, index) =>
      target({ findingId: `f-${index}`, resourceIds: [`resource-${index}`], region: undefined })
    );
    const { client, queries } = fakeClient(() => []);
    await mapSecurityHubFindings(findings, client);

    expect(queries).toHaveLength(2);
    for (const query of queries) {
      const ids = query.split('within(')[1].split(')')[0].split(', ');
      expect(ids.length).toBeLessThanOrEqual(50);
    }
  });

  it('returns zeroed counters and a failure for an empty batch or a failed read', async () => {
    const { client } = fakeClient(() => []);
    expect(await mapSecurityHubFindings([], client)).toEqual({
      counters: emptyMappingResult(),
      runnable: [],
    });

    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const failing = fakeClient(() => undefined);
    const outcome = await mapSecurityHubFindings([target()], failing.client);
    warn.mockRestore();
    expect(outcome).toEqual({
      counters: { ...emptyMappingResult(), failures: 1 },
      runnable: [],
    });
  });
});
