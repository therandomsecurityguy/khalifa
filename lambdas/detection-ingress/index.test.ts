import {
  TARGETED_RERUN_MESSAGE_MAX_FINDINGS,
  TARGETED_RERUN_MESSAGE_MAX_RESOURCES,
  buildTargetedRerunMessage,
  classifySecurityHubEnvelope,
  detectionIngressScope,
  emptyHeartbeatCounters,
  emptyTargetedCounters,
  runDetectionIngress,
  type IngressScope,
} from './index';
import { emptyMappingResult, type RunnableTarget } from './mapping';

const scope: IngressScope = {
  accountIds: new Set(['111122223333']),
  regions: new Set(['us-west-2']),
  parentScoped: false,
};

const finding = (overrides: Record<string, unknown> = {}) => ({
  Id: 'arn:aws:securityhub:us-west-2:111122223333:security-control/1.5/finding/abc',
  AwsAccountId: '111122223333',
  Region: 'us-west-2',
  Resources: [{ Id: 'arn:aws:iam::111122223333:user/root' }],
  ...overrides,
});

const envelope = (findings: unknown[], overrides: Record<string, unknown> = {}) => ({
  source: 'aws.securityhub',
  'detail-type': 'Security Hub Findings - Imported',
  detail: { findings },
  ...overrides,
});

describe('detectionIngressScope', () => {
  it('parses the collection scope from the environment', () => {
    const parsed = detectionIngressScope({
      COLLECTION_ACCOUNT_IDS: '111122223333,222233334444',
      COLLECTION_REGIONS: 'us-west-2,eu-west-1',
    });
    expect(parsed.accountIds).toEqual(new Set(['111122223333', '222233334444']));
    expect(parsed.regions).toEqual(new Set(['us-west-2', 'eu-west-1']));
    expect(parsed.parentScoped).toBe(false);
  });

  it('marks parent-based collections as parent scoped', () => {
    const parsed = detectionIngressScope({
      COLLECTION_PARENT_IDS: 'ou-abc1-12345678',
      COLLECTION_REGIONS: 'us-west-2',
    });
    expect(parsed.parentScoped).toBe(true);
  });

  it('fails without a collection scope', () => {
    expect(() => detectionIngressScope({ COLLECTION_REGIONS: 'us-west-2' })).toThrow(
      'COLLECTION_ACCOUNT_IDS or COLLECTION_PARENT_IDS is required'
    );
  });
});

describe('classifySecurityHubEnvelope', () => {
  it('accepts a valid envelope and classifies its findings', () => {
    const result = classifySecurityHubEnvelope(
      envelope([finding(), finding({ Id: 'finding-2', Resources: [] })]),
      scope
    );
    expect(result.status).toBe('accepted');
    expect(result.findings).toEqual([
      { status: 'counted', accountId: '111122223333', scope: 'approved', resourceCount: 1 },
      { status: 'unmapped', accountId: '111122223333', scope: 'approved', resourceCount: 0 },
    ]);
  });

  it.each([
    [null, 'invalid-json-object'],
    ['event', 'invalid-json-object'],
    [envelope([finding()], { source: 'aws.guardduty' }), 'unsupported-source'],
    [envelope([finding()], { 'detail-type': 'GuardDuty Finding' }), 'unsupported-detail-type'],
    [
      { source: 'aws.securityhub', 'detail-type': 'Security Hub Findings - Imported' },
      'invalid-detail',
    ],
    [envelope([] as unknown[], { detail: { findings: 'nope' } }), 'invalid-detail'],
  ])('rejects an unsupported envelope', (event, reason) => {
    const result = classifySecurityHubEnvelope(event, scope);
    expect(result.status).toBe('rejected');
    expect(result.reason).toBe(reason);
    expect(result.findings).toEqual([]);
  });

  it('rejects an envelope carrying more findings than the bound', () => {
    const findings = Array.from({ length: 101 }, (_value, index) => finding({ Id: `f-${index}` }));
    const result = classifySecurityHubEnvelope(envelope(findings), scope);
    expect(result.reason).toBe('too-many-findings');
  });

  it('rejects findings with malformed identity or scope fields', () => {
    const result = classifySecurityHubEnvelope(
      envelope([
        finding({ AwsAccountId: 'not-an-account' }),
        finding({ Id: '' }),
        finding({ Id: ' padded ' }),
        finding({ Region: 42 }),
        finding({ Region: 'eu-west-1' }),
        finding({ Resources: 'nope' }),
        finding({ Resources: [{ Id: `arn:aws:s3:::${'x'.repeat(2100)}` }] }),
      ]),
      scope
    );
    expect(result.status).toBe('accepted');
    expect(
      result.findings.map((entry) => (entry.status === 'rejected' ? entry.reason : entry.status))
    ).toEqual([
      'invalid-account',
      'invalid-finding-id',
      'invalid-finding-id',
      'invalid-region',
      'out-of-scope-region',
      'invalid-resources',
      'invalid-resource-id',
    ]);
  });

  it('rejects a finding whose resource claims to be an ARN but is not', () => {
    const result = classifySecurityHubEnvelope(
      envelope([finding({ Resources: [{ Id: 'arn:aws:' }] })]),
      scope
    );
    expect(result.findings[0]).toMatchObject({
      status: 'rejected',
      reason: 'invalid-resource-arn',
    });
  });

  it('rejects too many resources and out-of-scope accounts without parents', () => {
    const many = Array.from({ length: 201 }, (_value, index) => ({ Id: `resource-${index}` }));
    const result = classifySecurityHubEnvelope(
      envelope([finding({ Resources: many }), finding({ AwsAccountId: '999988887777' })]),
      scope
    );
    expect(result.findings[0]).toMatchObject({
      status: 'rejected',
      reason: 'too-many-resources',
    });
    expect(result.findings[1]).toMatchObject({
      status: 'rejected',
      reason: 'out-of-scope-account',
    });
  });

  it('counts findings from parent-scoped collections with unverified scope', () => {
    const result = classifySecurityHubEnvelope(
      envelope([finding({ AwsAccountId: '999988887777' })]),
      {
        ...scope,
        parentScoped: true,
      }
    );
    expect(result.findings[0]).toMatchObject({
      status: 'counted',
      accountId: '999988887777',
      scope: 'unverified',
    });
  });

  it('treats non-ARN resource identifiers as usable', () => {
    const result = classifySecurityHubEnvelope(
      envelope([finding({ Resources: [{ Id: 'i-0123456789abcdef0' }] })]),
      scope
    );
    expect(result.findings[0]).toMatchObject({ status: 'counted', resourceCount: 1 });
  });
});

const environment = {
  AWS_REGION: 'us-west-2',
  DETECTION_INGRESS_QUEUE_URL:
    'https://sqs.us-west-2.amazonaws.com/111122223333/khalifa-detection-ingress.fifo',
  COLLECTION_ACCOUNT_IDS: '111122223333',
  COLLECTION_REGIONS: 'us-west-2',
  HOME_ACCOUNT_ID: '111122223333',
};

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

const message = (id: string, body: unknown) => ({
  ReceiptHandle: `handle-${id}`,
  MessageId: id,
  Body: JSON.stringify(body),
});

describe('runDetectionIngress', () => {
  it('counts classified envelopes and deletes their messages', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [
        { Messages: [message('1', envelope([finding(), finding({ Id: 'f-2' })]))] },
        { Messages: [message('2', envelope([finding()], { source: 'aws.guardduty' }))] },
      ],
      controller
    );

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      signal: controller.signal,
    });

    expect(result).toEqual({
      messages: 2,
      acceptedEnvelopes: 1,
      rejectedEnvelopes: 1,
      findings: 2,
      rejectedFindings: 0,
      unmappedFindings: 0,
      unverifiedFindings: 0,
      redelivered: 0,
      mapping: emptyMappingResult(),
      targeted: emptyTargetedCounters(),
      heartbeat: emptyHeartbeatCounters(),
    });
    const deletes = sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand');
    expect(deletes).toHaveLength(2);
  });

  it('rejects unparseable bodies without leaving them for redelivery', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [{ Messages: [{ ReceiptHandle: 'handle-1', Body: '{not json' }] }],
      controller
    );

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      signal: controller.signal,
    });

    expect(result.rejectedEnvelopes).toBe(1);
    expect(result.redelivered).toBe(0);
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(1);
  });

  it('leaves a message for redelivery when classification throws unexpectedly', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches([{ Messages: [message('1', envelope([finding()]))] }], controller);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const classify = jest.fn(() => {
      throw new Error('unexpected defect');
    });

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      classify: classify as never,
      signal: controller.signal,
    });

    error.mockRestore();
    expect(result).toEqual({
      messages: 1,
      acceptedEnvelopes: 0,
      rejectedEnvelopes: 0,
      findings: 0,
      rejectedFindings: 0,
      unmappedFindings: 0,
      unverifiedFindings: 0,
      redelivered: 1,
      mapping: emptyMappingResult(),
      targeted: emptyTargetedCounters(),
      heartbeat: emptyHeartbeatCounters(),
    });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(0);
  });

  it('requires the queue URL', async () => {
    await expect(runDetectionIngress({}, {})).rejects.toThrow(
      'DETECTION_INGRESS_QUEUE_URL is required'
    );
  });

  it('maps findings read-only after deletion and counts the shadow results', async () => {
    const controller = new AbortController();
    const resourceArn = 'arn:aws:iam::111122223333:user/root';
    const findingArn = 'arn:aws:securityhub:us-west-2:111122223333:finding/finding-1';
    const event = envelope([
      finding({
        Id: 'finding-1',
        Severity: { Label: 'CRITICAL' },
        RecordState: 'ACTIVE',
      }),
    ]);
    const sqs = sqsWithBatches([{ Messages: [message('1', event)] }], controller);
    const queries: string[] = [];
    const mappingClient = {
      executeQuery: jest.fn(async (query: string) => {
        queries.push(query);
        if (query.includes(':finding/')) return [findingArn];
        return [resourceArn];
      }),
    };

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      mappingClient,
      signal: controller.signal,
    });

    expect(result.mapping).toEqual({
      findingsMapped: 1,
      findingsInGraph: 1,
      mappedResources: 1,
      unmappedResources: 0,
      exposedMappedResources: 1,
      rule018Hints: 1,
      skippedFindings: 0,
      failures: 0,
    });
    // No TARGETED_RERUN_QUEUE_URL in this environment: the runnable hint is
    // counted and withheld, not enqueued.
    expect(result.targeted).toEqual({
      runnableFindings: 1,
      enqueued: 0,
      withheld: 1,
      sendFailures: 0,
    });
    // Existence, exposure, and finding-vertex lookups, in that order.
    expect(queries).toHaveLength(3);
    expect(queries[1]).toContain('is_internet_exposed');
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(1);
  });

  it('enqueues one bounded target message per batch when the queue is configured', async () => {
    const controller = new AbortController();
    const resourceArn = 'arn:aws:iam::111122223333:user/root';
    const findingArn = 'arn:aws:securityhub:us-west-2:111122223333:finding/finding-1';
    const event = envelope([
      finding({ Id: 'finding-1', Severity: { Label: 'CRITICAL' }, RecordState: 'ACTIVE' }),
    ]);
    const sqs = sqsWithBatches([{ Messages: [message('1', event)] }], controller);
    const mappingClient = {
      executeQuery: jest.fn(async (query: string) =>
        query.includes(':finding/') ? [findingArn] : [resourceArn]
      ),
    };
    const targetEnvironment = {
      ...environment,
      TARGETED_RERUN_QUEUE_URL:
        'https://sqs.us-west-2.amazonaws.com/111122223333/khalifa-targeted-rerun.fifo',
    };

    const result = await runDetectionIngress(targetEnvironment, {
      sqsClient: sqs as never,
      mappingClient,
      signal: controller.signal,
    });

    expect(result.targeted).toEqual({
      runnableFindings: 1,
      enqueued: 1,
      withheld: 0,
      sendFailures: 0,
    });
    const send = sqs.sent.find((entry) => entry.command === 'SendMessageCommand');
    expect(send?.input.QueueUrl).toBe(targetEnvironment.TARGETED_RERUN_QUEUE_URL);
    expect(send?.input.MessageGroupId).toBe('targeted-rerun');
    expect(JSON.parse(String(send?.input.MessageBody))).toEqual({
      source: 'detection-ingress',
      ruleIds: ['RULE-018'],
      findingIds: ['finding-1'],
      resourceIds: [resourceArn],
    });
  });

  it('counts a failed enqueue and keeps processing', async () => {
    const controller = new AbortController();
    const resourceArn = 'arn:aws:iam::111122223333:user/root';
    const findingArn = 'arn:aws:securityhub:us-west-2:111122223333:finding/finding-1';
    const event = envelope([
      finding({ Id: 'finding-1', Severity: { Label: 'CRITICAL' }, RecordState: 'ACTIVE' }),
    ]);
    const sqs = sqsWithBatches([{ Messages: [message('1', event)] }], controller);
    const originalSend = sqs.send.getMockImplementation()!;
    sqs.send.mockImplementation((async (
      command: { constructor: { name: string } },
      options?: unknown
    ) => {
      if (command.constructor.name === 'SendMessageCommand') throw new Error('throttled');
      return (originalSend as (command: unknown, options?: unknown) => Promise<unknown>)(
        command,
        options
      );
    }) as never);
    const mappingClient = {
      executeQuery: jest.fn(async (query: string) =>
        query.includes(':finding/') ? [findingArn] : [resourceArn]
      ),
    };
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const result = await runDetectionIngress(
      {
        ...environment,
        TARGETED_RERUN_QUEUE_URL:
          'https://sqs.us-west-2.amazonaws.com/111122223333/khalifa-targeted-rerun.fifo',
      },
      { sqsClient: sqs as never, mappingClient, signal: controller.signal }
    );

    error.mockRestore();
    expect(result.targeted).toEqual({
      runnableFindings: 1,
      enqueued: 0,
      withheld: 0,
      sendFailures: 1,
    });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(1);
  });

  it('writes a startup heartbeat and flushes the first recorded event', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches([{ Messages: [message('1', envelope([finding()]))] }], controller);
    const writes: { nodes: unknown[] }[] = [];
    const writeGraph = jest.fn(async (batch: { nodes: unknown[] }) => {
      writes.push(batch);
      return { written: batch.nodes.length };
    });

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      writeGraph: writeGraph as never,
      signal: controller.signal,
    });

    expect(result.heartbeat).toEqual({ writes: 2, failures: 0 });
    const startup = writes[0].nodes[0] as { label: string; properties: Record<string, unknown> };
    expect(startup.label).toBe('DetectionIngressHeartbeat');
    expect(startup.properties.last_event_at).toBe('');
    expect(startup.properties.sources).toBe('securityhub');
    const flushed = writes[1].nodes[0] as { properties: Record<string, unknown> };
    expect(flushed.properties.last_event_at).not.toBe('');
  });

  it('throttles heartbeats inside the interval after the first event', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches(
      [
        { Messages: [message('1', envelope([finding()]))] },
        { Messages: [message('2', envelope([finding()]))] },
      ],
      controller
    );
    const writeGraph = jest.fn(async (batch: { nodes: unknown[] }) => ({
      written: batch.nodes.length,
    }));

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      writeGraph: writeGraph as never,
      signal: controller.signal,
    });

    // Startup + first event; the second batch lands inside the interval.
    expect(result.heartbeat).toEqual({ writes: 2, failures: 0 });
    expect(writeGraph).toHaveBeenCalledTimes(2);
  });

  it('counts heartbeat failures without breaking processing', async () => {
    const controller = new AbortController();
    const sqs = sqsWithBatches([{ Messages: [message('1', envelope([finding()]))] }], controller);
    const writeGraph = jest.fn(async () => {
      throw new Error('graph-writer down');
    });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);

    const result = await runDetectionIngress(environment, {
      sqsClient: sqs as never,
      writeGraph: writeGraph as never,
      signal: controller.signal,
    });

    warn.mockRestore();
    expect(result.heartbeat).toEqual({ writes: 0, failures: 2 });
    expect(sqs.sent.filter((entry) => entry.command === 'DeleteMessageCommand')).toHaveLength(1);
  });
});

describe('buildTargetedRerunMessage', () => {
  it('caps findings and resources per message', () => {
    const runnable: RunnableTarget[] = Array.from({ length: 30 }, (_value, index) => ({
      findingId: `f-${index}`,
      resourceIds: [`resource-${index}`],
    }));
    const body = JSON.parse(buildTargetedRerunMessage(runnable));
    expect(body.ruleIds).toEqual(['RULE-018']);
    expect(body.findingIds).toHaveLength(TARGETED_RERUN_MESSAGE_MAX_FINDINGS);
    expect(body.resourceIds).toHaveLength(TARGETED_RERUN_MESSAGE_MAX_FINDINGS);

    const wide = JSON.parse(
      buildTargetedRerunMessage([
        {
          findingId: 'f',
          resourceIds: Array.from({ length: 60 }, (_value, index) => `resource-${index}`),
        },
      ])
    );
    expect(wide.resourceIds).toHaveLength(TARGETED_RERUN_MESSAGE_MAX_RESOURCES);
  });
});
