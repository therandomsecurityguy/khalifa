import type { AthenaClient } from '@aws-sdk/client-athena';
import {
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
} from '@aws-sdk/client-athena';
import { BatchWriteItemCommand, type DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { unmarshall } from '@aws-sdk/util-dynamodb';
import {
  analyzeCloudTrail,
  normalizeAthenaResultsLocation,
  validateAnalysisDays,
  validateAthenaDatabase,
} from './index';

const environment = {
  ATHENA_DATABASE: 'cloudtrail_database',
  ATHENA_WORKGROUP: 'cloudtrail_workgroup',
  ATHENA_RESULTS_S3_LOCATION: 's3://results-bucket/cloudtrail',
  ACCESS_ANALYZER_TABLE: 'AccessAnalyzerCache',
  ANALYSIS_DAYS: '90',
};

function row(index: number, count = String(index + 1), used = '2026-09-09T10:00:00Z') {
  const values = [
    `arn:aws:iam::111122223333:role/Role${index}`,
    's3.amazonaws.com',
    `Action${index}`,
    count,
    used,
  ];
  return { Data: values.map((VarCharValue) => ({ VarCharValue })) };
}

const header = {
  Data: ['principal_arn', 'eventsource', 'eventname', 'event_count', 'last_used'].map(
    (VarCharValue) => ({ VarCharValue })
  ),
};

function athena(pages: unknown[], state = 'SUCCEEDED') {
  let page = 0;
  return jest.fn(async (command: unknown) => {
    if (command instanceof StartQueryExecutionCommand) return { QueryExecutionId: 'query-123' };
    if (command instanceof GetQueryExecutionCommand) {
      return { QueryExecution: { Status: { State: state, StateChangeReason: 'query failed' } } };
    }
    if (command instanceof GetQueryResultsCommand) return pages[page++];
    throw new Error('Unexpected Athena command');
  });
}

function dependencies(athenaSend: jest.Mock, dynamoSend: jest.Mock, sleep = jest.fn()) {
  return {
    athenaClient: { send: athenaSend } as unknown as AthenaClient,
    dynamoClient: { send: dynamoSend } as unknown as DynamoDBClient,
    sleep: sleep.mockResolvedValue(undefined),
    now: () => new Date('2026-09-10T12:00:00.000Z'),
  };
}

// A denied-spike scenario fit for joint scoring: a noisy thirty-day baseline
// (alternating 40/20) with one 100-count evaluation day. Its deviation is
// (100 - 30) / 10 = 7, so the blast-radius weight is observable exactly.
function deniedSpikeScenario() {
  const principal = 'arn:aws:sts::111122223333:assumed-role/Deployer/session-1';
  const day = (offset: number) =>
    new Date(Date.parse('2026-09-10T00:00:00Z') + offset * 86_400_000).toISOString().slice(0, 10);
  const deniedRow = (dayText: string, count: number) => ({
    Data: [
      principal,
      '198.51.100.7',
      dayText,
      String(count),
      `${dayText}T01:00:00Z`,
      `${dayText}T02:00:00Z`,
    ].map((VarCharValue) => ({ VarCharValue })),
  });
  const header = {
    Data: ['principal_arn', 'source_ip', 'day', 'event_count', 'first_seen', 'last_seen'].map(
      (VarCharValue) => ({ VarCharValue })
    ),
  };
  const emptyAnomalyPage = {
    ResultSet: {
      Rows: [
        ['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen'].map(
          (VarCharValue) => ({ VarCharValue })
        ),
      ],
    },
  };
  const deniedPage = {
    ResultSet: {
      Rows: [
        header,
        ...Array.from({ length: 30 }, (_, index) => {
          const offset = -36 + index;
          return deniedRow(day(offset), offset % 2 === 0 ? 40 : 20);
        }),
        deniedRow(day(-3), 100),
      ],
    },
  };
  return {
    principal,
    pages: [
      { ResultSet: { Rows: [header, row(0)] } },
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      deniedPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
      emptyAnomalyPage,
    ],
  };
}

describe('CloudTrail analyzer', () => {
  it('validates query inputs before calling AWS', async () => {
    expect(normalizeAthenaResultsLocation(' s3://results/prefix ')).toBe('s3://results/prefix/');
    expect(() => normalizeAthenaResultsLocation('https://results/prefix')).toThrow('s3://');
    expect(validateAnalysisDays('30')).toBe(30);
    expect(() => validateAnalysisDays(366)).toThrow('between 1 and 365');
    expect(validateAthenaDatabase('cloudtrail_database')).toBe('cloudtrail_database');

    const athenaSend = jest.fn();
    await expect(
      analyzeCloudTrail({}, dependencies(athenaSend, jest.fn()), {
        ...environment,
        ATHENA_DATABASE: 'db; DROP TABLE logs',
      })
    ).rejects.toThrow('unquoted Athena identifier');
    expect(athenaSend).not.toHaveBeenCalled();
  });

  it('paginates results, skips one header, batches writes, and retries unprocessed items', async () => {
    const rows = Array.from({ length: 26 }, (_, index) => row(index));
    const athenaSend = athena([
      { ResultSet: { Rows: [header, ...rows.slice(0, 25)] }, NextToken: 'next' },
      { ResultSet: { Rows: rows.slice(25) } },
    ]);
    const dynamoSend = jest
      .fn()
      .mockImplementationOnce((command: BatchWriteItemCommand) => ({
        UnprocessedItems: {
          AccessAnalyzerCache: [command.input.RequestItems!.AccessAnalyzerCache![24]],
        },
      }))
      .mockResolvedValue({});
    const sleep = jest.fn();

    await expect(
      analyzeCloudTrail({ days: 30 }, dependencies(athenaSend, dynamoSend, sleep), environment)
    ).resolves.toEqual({ recordsProcessed: 26, queryExecutionId: 'query-123', anomalies: 0 });

    const start = athenaSend.mock.calls[0][0] as StartQueryExecutionCommand;
    expect(start.input.ResultConfiguration?.OutputLocation).toBe('s3://results-bucket/cloudtrail/');
    expect(start.input.QueryString).toContain("interval '30' day");
    expect(start.input.QueryString).toContain(
      "log_date >= date_format(current_date - interval '30' day, '%Y/%m/%d')"
    );
    expect(dynamoSend).toHaveBeenCalledTimes(3);
    expect(
      (dynamoSend.mock.calls[0][0] as BatchWriteItemCommand).input.RequestItems!.AccessAnalyzerCache
    ).toHaveLength(25);
    expect(
      (dynamoSend.mock.calls[1][0] as BatchWriteItemCommand).input.RequestItems!.AccessAnalyzerCache
    ).toHaveLength(1);
    expect(
      unmarshall(
        (dynamoSend.mock.calls[2][0] as BatchWriteItemCommand).input.RequestItems!
          .AccessAnalyzerCache![0].PutRequest!.Item!
      )
    ).toMatchObject({ eventName: 'Action25', eventCount: 26 });
    expect(sleep).toHaveBeenCalledWith(100);
  });

  it('rejects malformed result rows before persistence', async () => {
    const dynamoSend = jest.fn();
    await expect(
      analyzeCloudTrail(
        {},
        dependencies(
          athena([{ ResultSet: { Rows: [header, row(0, 'not-a-number')] } }]),
          dynamoSend
        ),
        environment
      )
    ).rejects.toThrow('event_count must be an integer');
    expect(dynamoSend).not.toHaveBeenCalled();
  });

  it('fails after bounded retries leave unprocessed items', async () => {
    const dynamoSend = jest.fn((command: BatchWriteItemCommand) => ({
      UnprocessedItems: { AccessAnalyzerCache: command.input.RequestItems!.AccessAnalyzerCache },
    }));

    await expect(
      analyzeCloudTrail(
        {},
        dependencies(athena([{ ResultSet: { Rows: [header, row(0)] } }]), dynamoSend),
        environment
      )
    ).rejects.toThrow('exhausted 5 attempts');
    expect(dynamoSend).toHaveBeenCalledTimes(5);
  });

  it('propagates failed Athena queries without persisting', async () => {
    const dynamoSend = jest.fn();
    await expect(
      analyzeCloudTrail({}, dependencies(athena([], 'FAILED'), dynamoSend), environment)
    ).rejects.toThrow('Athena query FAILED: query failed');
    expect(dynamoSend).not.toHaveBeenCalled();
  });

  it('skips anomaly persistence when the graph writer is not configured', async () => {
    const athenaSend = athena([{ ResultSet: { Rows: [header, row(0)] } }]);
    const writeAnomalies = jest.fn();

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      environment
    );

    expect(result).toEqual({ recordsProcessed: 1, queryExecutionId: 'query-123', anomalies: 0 });
    expect(writeAnomalies).not.toHaveBeenCalled();
  });

  it('writes anomaly nodes to the graph writer with a reconcile tombstone', async () => {
    const usagePage = { ResultSet: { Rows: [header, row(0)] } };
    const anomalyHeader = [
      'principal_arn',
      'source_ip',
      'event_count',
      'first_seen',
      'last_seen',
    ].map((VarCharValue) => ({ VarCharValue }));
    const rootRows = {
      ResultSet: {
        Rows: [
          anomalyHeader,
          {
            Data: [
              'arn:aws:iam::111122223333:root',
              '203.0.113.50',
              '5',
              '2026-09-09T10:00:00Z',
              '2026-09-10T10:00:00Z',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
        ],
      },
    };
    const deniedRows = { ResultSet: { Rows: [anomalyHeader] } };
    const detailHeader = [
      'principal_arn',
      'source_ip',
      'event_count',
      'first_seen',
      'last_seen',
      'detail',
    ].map((VarCharValue) => ({ VarCharValue }));
    const newApiRows = {
      ResultSet: {
        Rows: [
          detailHeader,
          {
            Data: [
              'arn:aws:iam::111122223333:user/deploy',
              '203.0.113.9',
              '4',
              '2026-09-10T02:00:00Z',
              '2026-09-10T02:30:00Z',
              'CreateUser, AttachUserPolicy',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
        ],
      },
    };
    const unusualHourRows = {
      ResultSet: {
        Rows: [
          detailHeader,
          {
            Data: [
              'arn:aws:iam::111122223333:user/deploy',
              '203.0.113.9',
              '3',
              '2026-09-10T03:00:00Z',
              '2026-09-10T03:20:00Z',
              '3',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
        ],
      },
    };
    const athenaSend = athena([
      usagePage,
      rootRows,
      newApiRows,
      unusualHourRows,
      { ResultSet: { Rows: [detailHeader] } },
      deniedRows,
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
    ]);
    type AnomalyNode = { id: string; properties: Record<string, unknown> };
    type AnomalyWriteBatch = {
      nodes: AnomalyNode[];
      reconcile?: { scope: string; runId: string; observedAt: string };
      observedAt: string;
    };
    const writeAnomalies = jest.fn(async (batch: AnomalyWriteBatch) => ({
      written: batch.nodes.length,
    }));

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      { ...environment, GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn' }
    );

    expect(result.anomalies).toBe(3);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(3);

    const rootNode = nodeBatches[0].nodes[0];
    expect(rootNode.properties.anomaly_type).toBe('ROOT_USAGE');
    expect(rootNode.id).toMatch(
      /^arn:aws:khalifa:anomaly:111122223333:cloudtrail-anomaly\/ROOT_USAGE\/[0-9a-f]{24}$/
    );
    expect(rootNode.properties).toMatchObject({
      principal_arn: 'arn:aws:iam::111122223333:root',
      source_ip: '203.0.113.50',
      event_count: 5,
      collection_scope: 'cloudtrail-anomalies',
    });

    const newApiNode = nodeBatches[1].nodes[0];
    expect(newApiNode.properties.anomaly_type).toBe('NEW_API_FOR_PRINCIPAL');
    expect(newApiNode.properties.detail).toBe('CreateUser, AttachUserPolicy');

    const unusualHourNode = nodeBatches[2].nodes[0];
    expect(unusualHourNode.properties.anomaly_type).toBe('UNUSUAL_HOUR_ACTIVITY');
    expect(unusualHourNode.properties.detail).toBe('3');

    const reconcileBatch = writeAnomalies.mock.calls
      .map((call) => call[0])
      .find((batch) => batch.reconcile);
    expect(reconcileBatch?.reconcile).toEqual({
      scope: 'cloudtrail-anomalies',
      runId: expect.any(String),
      observedAt: '2026-09-10T12:00:00.000Z',
    });

    const startedQueries = athenaSend.mock.calls.filter(
      ([command]) => command instanceof StartQueryExecutionCommand
    );
    expect(startedQueries).toHaveLength(12);
  });

  it('joint-scores deviation records with the principal blast radius', async () => {
    const { principal, pages } = deniedSpikeScenario();
    const athenaSend = athena(pages);
    const writeAnomalies = jest.fn(async (batch: { nodes: unknown[] }) => ({
      written: batch.nodes.length,
    }));
    const fetchBlastRadii = jest.fn(async () => new Map([[principal, 'admin' as const]]));

    const result = await analyzeCloudTrail(
      {},
      {
        ...dependencies(athenaSend, jest.fn().mockResolvedValue({})),
        writeAnomalies,
        fetchBlastRadii,
      },
      { ...environment, GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn' }
    );

    expect(result.anomalies).toBe(1);
    expect(fetchBlastRadii).toHaveBeenCalledWith([principal]);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);
    expect(nodeBatches[0].nodes[0]).toMatchObject({
      properties: {
        anomaly_type: 'ACCESS_DENIED_SPIKE',
        deviation: 7,
        principal_blast_radius: 'admin',
        deviation_factor: 7,
      },
    });
  });

  it('ranks deviations as unknown when the graph read fails', async () => {
    const { principal, pages } = deniedSpikeScenario();
    const athenaSend = athena(pages);
    const writeAnomalies = jest.fn(async (batch: { nodes: unknown[] }) => ({
      written: batch.nodes.length,
    }));
    const fetchBlastRadii = jest.fn(async () => {
      throw new Error('graph unavailable');
    });

    const result = await analyzeCloudTrail(
      {},
      {
        ...dependencies(athenaSend, jest.fn().mockResolvedValue({})),
        writeAnomalies,
        fetchBlastRadii,
      },
      { ...environment, GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn' }
    );

    expect(result.anomalies).toBe(1);
    expect(fetchBlastRadii).toHaveBeenCalledWith([principal]);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);
    expect(nodeBatches[0].nodes[0]).toMatchObject({
      properties: {
        principal_blast_radius: 'unknown',
        deviation_factor: 5.25,
      },
    });
  });

  it('scores secret reads from stored baselines and weights them by blast radius', async () => {
    const principal = 'arn:aws:iam::111122223333:role/app';
    const values = (rowValues: string[]) => rowValues.map((VarCharValue) => ({ VarCharValue }));
    const day = (offset: number) =>
      new Date(Date.parse('2026-09-10T00:00:00Z') + offset * 86_400_000).toISOString().slice(0, 10);
    const emptyResults = { ResultSet: { Rows: [] } };

    const activityRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'day', 'first_seen', 'event_count']),
          ...Array.from({ length: 30 }, (_, index) => {
            const dayText = day(-37 + index);
            return { Data: values([principal, dayText, `${dayText}T01:00:00Z`, '10', '0']) };
          }),
        ],
      },
    };
    const ipRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen']),
          {
            Data: values([
              principal,
              '10.0.0.1',
              '50',
              '2026-07-01T00:00:00Z',
              '2026-09-01T00:00:00Z',
            ]),
          },
        ],
      },
    };
    const serviceRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'eventsource', 'event_count', 'first_seen']),
          { Data: values([principal, 's3.amazonaws.com', '300', '2026-07-01T00:00:00Z']) },
        ],
      },
    };
    const hourRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'hour_of_day', 'event_count']),
          { Data: values([principal, '8', '300']) },
        ],
      },
    };
    const recentReadRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen']),
          {
            Data: values([
              principal,
              '198.51.100.7',
              '12',
              '2026-09-10T03:00:00Z',
              '2026-09-10T11:00:00Z',
            ]),
          },
        ],
      },
    };
    const athenaSend = athena([
      { ResultSet: { Rows: [header, row(0)] } },
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      recentReadRows,
      emptyResults,
      activityRows,
      ipRows,
      serviceRows,
      hourRows,
    ]);
    type AnomalyWriteBatch = {
      nodes: Array<{ properties: Record<string, unknown> }>;
      reconcile?: unknown;
    };
    const dynamoSend = jest.fn().mockResolvedValue({});
    const writeAnomalies = jest.fn(async (batch: AnomalyWriteBatch) => ({
      written: batch.nodes.length,
    }));
    const fetchBlastRadii = jest.fn(async () => new Map([[principal, 'admin' as const]]));

    const result = await analyzeCloudTrail(
      {},
      {
        ...dependencies(athenaSend, dynamoSend),
        writeAnomalies,
        fetchBlastRadii,
      },
      {
        ...environment,
        GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn',
        BEHAVIOR_BASELINE_TABLE: 'BehaviorBaselines',
      }
    );

    expect(result.anomalies).toBe(1);
    expect(fetchBlastRadii).toHaveBeenCalledWith([principal]);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);
    expect(nodeBatches[0].nodes[0].properties).toMatchObject({
      anomaly_type: 'SECRET_READ_NEW_SOURCE_IP',
      principal_arn: principal,
      source_ip: '198.51.100.7',
      deviation_score: 1,
      deviation_method: 'baseline',
      baseline_sample_days: 30,
      off_hours: true,
      new_service: true,
      principal_blast_radius: 'admin',
      deviation_factor: 1,
    });

    const baselineWrite = dynamoSend.mock.calls
      .map(([command]) => command)
      .find(
        (command) =>
          command instanceof BatchWriteItemCommand &&
          command.input.RequestItems?.BehaviorBaselines !== undefined
      );
    expect(baselineWrite).toBeDefined();
    expect(
      unmarshall(
        (baselineWrite as BatchWriteItemCommand).input.RequestItems!.BehaviorBaselines![0]
          .PutRequest!.Item!
      )
    ).toMatchObject({ principalArn: principal, activeDays: 30, ttl: expect.any(Number) });
  });

  it('scores stored-profile denied spikes and skips pairs the daily detector already flagged', async () => {
    const deployer = 'arn:aws:sts::111122223333:assumed-role/Deployer/session-1';
    const nightly = 'arn:aws:iam::111122223333:role/nightly-job';
    const values = (rowValues: string[]) => rowValues.map((VarCharValue) => ({ VarCharValue }));
    const day = (offset: number) =>
      new Date(Date.parse('2026-09-10T00:00:00Z') + offset * 86_400_000).toISOString().slice(0, 10);
    const emptyResults = { ResultSet: { Rows: [] } };
    const anomalyHeader = {
      ResultSet: {
        Rows: [
          ['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen'].map(
            (VarCharValue) => ({ VarCharValue })
          ),
        ],
      },
    };
    const deniedHeader = {
      ResultSet: {
        Rows: [
          ['principal_arn', 'source_ip', 'day', 'event_count', 'first_seen', 'last_seen'].map(
            (VarCharValue) => ({ VarCharValue })
          ),
        ],
      },
    };
    const deniedRow = (principal: string, dayText: string, count: number) => ({
      Data: values([
        principal,
        '198.51.100.7',
        dayText,
        String(count),
        `${dayText}T01:00:00Z`,
        `${dayText}T02:00:00Z`,
      ]),
    });
    const dailyPage = {
      ResultSet: {
        Rows: [
          deniedHeader.ResultSet.Rows[0],
          ...Array.from({ length: 30 }, (_, index) => {
            const offset = -36 + index;
            return deniedRow(deployer, day(offset), offset % 2 === 0 ? 40 : 20);
          }),
          deniedRow(deployer, day(-3), 100),
        ],
      },
    };
    const recentDeniedRows = {
      ResultSet: {
        Rows: [
          anomalyHeader.ResultSet.Rows[0],
          {
            Data: values([
              deployer,
              '198.51.100.7',
              '100',
              '2026-09-09T01:00:00Z',
              '2026-09-09T02:00:00Z',
            ]),
          },
          {
            Data: values([
              nightly,
              '203.0.113.9',
              '30',
              '2026-09-08T01:00:00Z',
              '2026-09-09T02:00:00Z',
            ]),
          },
        ],
      },
    };
    const activityRows = {
      ResultSet: {
        Rows: [
          values(['principal_arn', 'day', 'first_seen', 'event_count', 'denied_count']),
          ...Array.from({ length: 30 }, (_, index) => {
            const dayText = day(-37 + index);
            return { Data: values([deployer, dayText, `${dayText}T01:00:00Z`, '10', '0']) };
          }),
          ...Array.from({ length: 30 }, (_, index) => {
            const dayText = day(-37 + index);
            return { Data: values([nightly, dayText, `${dayText}T01:00:00Z`, '10', '0']) };
          }),
        ],
      },
    };
    const athenaSend = athena([
      { ResultSet: { Rows: [header, row(0)] } },
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      dailyPage,
      emptyResults,
      recentDeniedRows,
      activityRows,
      emptyResults,
      emptyResults,
      emptyResults,
    ]);
    type AnomalyWriteBatch = {
      nodes: Array<{ properties: Record<string, unknown> }>;
      reconcile?: unknown;
    };
    const writeAnomalies = jest.fn(async (batch: AnomalyWriteBatch) => ({
      written: batch.nodes.length,
    }));
    const fetchBlastRadii = jest.fn(
      async () =>
        new Map([
          [deployer, 'none' as const],
          [nightly, 'admin' as const],
        ])
    );

    const result = await analyzeCloudTrail(
      {},
      {
        ...dependencies(athenaSend, jest.fn().mockResolvedValue({})),
        writeAnomalies,
        fetchBlastRadii,
      },
      { ...environment, GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn' }
    );

    // The per-day detector flags Deployer; the stored view flags Nightly but
    // skips Deployer's pair, so exactly two records exist.
    expect(result.anomalies).toBe(2);
    expect(fetchBlastRadii).toHaveBeenCalledWith([deployer]);
    expect(fetchBlastRadii).toHaveBeenCalledWith([nightly]);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(2);

    const dailyNode = nodeBatches[0].nodes[0].properties;
    expect(dailyNode).toMatchObject({
      anomaly_type: 'ACCESS_DENIED_SPIKE',
      principal_arn: deployer,
      deviation: 7,
      basis: 'baseline',
      principal_blast_radius: 'none',
      deviation_factor: 3.5,
    });
    expect(dailyNode).not.toHaveProperty('deviation_score');

    const storedNode = nodeBatches[1].nodes[0].properties;
    expect(storedNode).toMatchObject({
      anomaly_type: 'ACCESS_DENIED_SPIKE',
      principal_arn: nightly,
      event_count: 30,
      deviation_score: 0.69,
      deviation_method: 'baseline',
      baseline_sample_days: 30,
      baseline_expected: 20,
      principal_blast_radius: 'admin',
      deviation_factor: 0.69,
    });
  });

  it('detects canary credential usage when canary principals are configured', async () => {
    const usagePage = { ResultSet: { Rows: [header, row(0)] } };
    const anomalyHeader = [
      'principal_arn',
      'source_ip',
      'event_count',
      'first_seen',
      'last_seen',
    ].map((VarCharValue) => ({ VarCharValue }));
    const canaryRows = {
      ResultSet: {
        Rows: [
          anomalyHeader,
          {
            Data: [
              'arn:aws:iam::111122223333:user/khalifa-canary-1',
              '198.51.100.99',
              '2',
              '2026-09-10T00:00:00Z',
              '2026-09-10T09:30:00Z',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
        ],
      },
    };
    const emptyRows = { ResultSet: { Rows: [anomalyHeader] } };
    const emptyDetailRows = {
      ResultSet: {
        Rows: [
          ['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen', 'detail'].map(
            (VarCharValue) => ({ VarCharValue })
          ),
        ],
      },
    };
    const athenaSend = athena([
      usagePage,
      emptyRows,
      emptyDetailRows,
      emptyDetailRows,
      emptyDetailRows,
      emptyRows,
      canaryRows,
      emptyRows,
      emptyRows,
      emptyRows,
      emptyRows,
      emptyRows,
      emptyRows,
    ]);
    const writeAnomalies = jest.fn(async (batch: { nodes: unknown[] }) => ({
      written: batch.nodes.length,
    }));

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      {
        ...environment,
        GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn',
        CANARY_PRINCIPAL_ARNS: 'arn:aws:iam::111122223333:user/khalifa-canary-1',
      }
    );

    expect(result.anomalies).toBe(1);

    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);

    const canaryNode = nodeBatches[0].nodes[0] as {
      id: string;
      properties: Record<string, unknown>;
    };
    expect(canaryNode.id).toMatch(
      /^arn:aws:khalifa:anomaly:111122223333:cloudtrail-anomaly\/CANARY_USED\/[0-9a-f]{24}$/
    );
    expect(canaryNode.properties).toMatchObject({
      anomaly_type: 'CANARY_USED',
      principal_arn: 'arn:aws:iam::111122223333:user/khalifa-canary-1',
      source_ip: '198.51.100.99',
      event_count: 2,
    });

    const canaryQuery = athenaSend.mock.calls
      .map(([command]) => (command as StartQueryExecutionCommand).input.QueryString || '')
      .find((sql) =>
        sql.includes("useridentity.arn IN ('arn:aws:iam::111122223333:user/khalifa-canary-1')")
      );
    expect(canaryQuery).toBeDefined();
    expect(
      athenaSend.mock.calls.filter(([c]) => c instanceof StartQueryExecutionCommand)
    ).toHaveLength(13);
  });

  it('flags shadow AI usage except for allowlisted principals', async () => {
    const usagePage = { ResultSet: { Rows: [header, row(0)] } };
    const detailHeader = {
      ResultSet: {
        Rows: [
          ['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen', 'detail'].map(
            (VarCharValue) => ({ VarCharValue })
          ),
        ],
      },
    };
    const anomalyHeader = {
      ResultSet: {
        Rows: [
          ['principal_arn', 'source_ip', 'event_count', 'first_seen', 'last_seen'].map(
            (VarCharValue) => ({ VarCharValue })
          ),
        ],
      },
    };
    const shadowRows = {
      ResultSet: {
        Rows: [
          detailHeader.ResultSet.Rows[0],
          {
            Data: [
              'arn:aws:iam::111122223333:user/approved-bot',
              '203.0.113.9',
              '2',
              '2026-09-09T10:00:00Z',
              '2026-09-09T11:00:00Z',
              'ListAgents',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
          {
            Data: [
              'arn:aws:sts::111122223333:assumed-role/BedrockTeam',
              '203.0.113.10',
              '5',
              '2026-09-09T09:00:00Z',
              '2026-09-09T12:00:00Z',
              'CreateAgent, StartJob',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
          {
            Data: [
              'arn:aws:sts::111122223333:assumed-role/MysteryTeam',
              '203.0.113.11',
              '1',
              '2026-09-09T08:00:00Z',
              '2026-09-09T08:30:00Z',
              'CreateModelCustomizationJob',
            ].map((VarCharValue) => ({ VarCharValue })),
          },
        ],
      },
    };
    const athenaSend = athena([
      usagePage,
      anomalyHeader,
      detailHeader,
      detailHeader,
      shadowRows,
      detailHeader,
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
      { ResultSet: { Rows: [] } },
    ]);
    const writeAnomalies = jest.fn(async (batch: { nodes: unknown[] }) => ({
      written: batch.nodes.length,
    }));

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      {
        ...environment,
        GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn',
        AI_PRINCIPAL_ALLOWLIST:
          'arn:aws:iam::111122223333:user/approved-bot, arn:aws:iam::111122223333:role/BedrockTeam',
      }
    );

    expect(result.anomalies).toBe(1);
    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);
    const node = nodeBatches[0].nodes[0] as { properties: Record<string, unknown> };
    expect(node.properties).toMatchObject({
      anomaly_type: 'SHADOW_AI_USAGE',
      principal_arn: 'arn:aws:sts::111122223333:assumed-role/MysteryTeam',
      source_ip: '203.0.113.11',
      detail: 'CreateModelCustomizationJob',
    });
  });

  it('rejects invalid canary ARNs before starting any queries', async () => {
    const athenaSend = jest.fn();
    await expect(
      analyzeCloudTrail({}, dependencies(athenaSend, jest.fn()), {
        ...environment,
        CANARY_PRINCIPAL_ARNS: "arn:aws:iam::111:user/x'; DROP TABLE logs",
      })
    ).rejects.toThrow('CANARY_PRINCIPAL_ARNS contains an invalid IAM user ARN');
    expect(athenaSend).not.toHaveBeenCalled();
  });
});

describe('CloudTrail analyzer: model-invocation input', () => {
  it('runs the invocation baselines when the Glue table is configured', async () => {
    const invocationHeader = {
      Data: ['principal_arn', 'day', 'invocation_count', 'models', 'first_seen', 'last_seen'].map(
        (VarCharValue) => ({ VarCharValue })
      ),
    };
    const values = (rowValues: string[]) => rowValues.map((VarCharValue) => ({ VarCharValue }));
    const invocationRows = {
      ResultSet: {
        Rows: [
          invocationHeader,
          {
            Data: values([
              'arn:aws:iam::111122223333:role/Baseline',
              '2026-08-05',
              '1',
              'amazon.titan-text',
              '2026-08-05T01:00:00Z',
              '2026-08-05T02:00:00Z',
            ]),
          },
          {
            Data: values([
              'arn:aws:iam::111122223333:role/AgentRunner',
              '2026-09-09',
              '480',
              'anthropic.claude-3-sonnet',
              '2026-09-09T01:00:00Z',
              '2026-09-09T02:00:00Z',
            ]),
          },
        ],
      },
    };
    const emptyResults = { ResultSet: { Rows: [] } };
    const athenaSend = athena([
      { ResultSet: { Rows: [header, row(0)] } },
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      invocationRows,
    ]);
    type AnomalyWriteBatch = {
      nodes: Array<{ properties: Record<string, unknown> }>;
      reconcile?: unknown;
    };
    const writeAnomalies = jest.fn(async (batch: AnomalyWriteBatch) => ({
      written: batch.nodes.length,
    }));

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      {
        ...environment,
        GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn',
        MODEL_INVOCATION_LOGS_TABLE: 'model_invocation_logs',
      }
    );

    expect(result.anomalies).toBe(1);
    const nodeBatches = writeAnomalies.mock.calls
      .map((call) => call[0])
      .filter((batch) => batch.nodes.length > 0);
    expect(nodeBatches).toHaveLength(1);
    expect(nodeBatches[0].nodes[0].properties).toMatchObject({
      anomaly_type: 'AI_INVOCATION_FIRST_USE',
      principal_arn: 'arn:aws:iam::111122223333:role/AgentRunner',
      event_count: 480,
      source_ip: '',
      basis: 'baseline',
    });
    expect(nodeBatches[0].nodes[0].properties.detail).toContain('anthropic.claude-3-sonnet');

    const startedQueries = athenaSend.mock.calls.filter(
      ([command]) => command instanceof StartQueryExecutionCommand
    );
    expect(startedQueries).toHaveLength(13);
    const invocationQuery = startedQueries[12][0] as StartQueryExecutionCommand;
    expect(invocationQuery.input.QueryString).toContain('model_invocation_logs');
  });

  it('skips the invocation input when the table is not configured', async () => {
    const emptyResults = { ResultSet: { Rows: [] } };
    const athenaSend = athena([
      { ResultSet: { Rows: [header, row(0)] } },
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
      emptyResults,
    ]);
    const writeAnomalies = jest.fn(async () => ({ written: 0 }));

    const result = await analyzeCloudTrail(
      {},
      { ...dependencies(athenaSend, jest.fn().mockResolvedValue({})), writeAnomalies },
      { ...environment, GRAPH_WRITER_FUNCTION_NAME: 'graph-writer-fn' }
    );

    expect(result.anomalies).toBe(0);
    const startedQueries = athenaSend.mock.calls.filter(
      ([command]) => command instanceof StartQueryExecutionCommand
    );
    expect(startedQueries).toHaveLength(12);
  });
});
