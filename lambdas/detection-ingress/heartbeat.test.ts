import { defaultHeartbeatWriter, heartbeatNode } from './heartbeat';

describe('heartbeatNode', () => {
  it('builds the operational-only heartbeat vertex', () => {
    const node = heartbeatNode(
      { AWS_REGION: 'us-west-2', HOME_ACCOUNT_ID: '111122223333' },
      {
        startedAt: '2026-11-29T10:00:00.000Z',
        lastEventAt: '2026-11-29T10:05:00.000Z',
        updatedAt: '2026-11-29T10:05:00.000Z',
      }
    );

    expect(node).toEqual({
      id: 'arn:aws:khalifa:us-west-2:111122223333:detection-ingress/heartbeat',
      label: 'DetectionIngressHeartbeat',
      observedAt: '2026-11-29T10:05:00.000Z',
      properties: {
        id: 'heartbeat',
        arn: 'arn:aws:khalifa:us-west-2:111122223333:detection-ingress/heartbeat',
        account_id: '111122223333',
        region: 'us-west-2',
        service: 'detection-ingress',
        sources: 'securityhub',
        started_at: '2026-11-29T10:00:00.000Z',
        last_event_at: '2026-11-29T10:05:00.000Z',
        updated_at: '2026-11-29T10:05:00.000Z',
      },
    });
  });

  it('records an absent event time as empty, never as a claim', () => {
    const node = heartbeatNode(
      { AWS_REGION: 'us-west-2', HOME_ACCOUNT_ID: '111122223333' },
      {
        startedAt: '2026-11-29T10:00:00.000Z',
        lastEventAt: null,
        updatedAt: '2026-11-29T10:00:00.000Z',
      }
    );

    expect(node.properties?.last_event_at).toBe('');
  });
});

describe('defaultHeartbeatWriter', () => {
  it('is absent without a URL or token and present with both', () => {
    expect(defaultHeartbeatWriter({})).toBeUndefined();
    expect(
      defaultHeartbeatWriter({ GRAPH_WRITER_URL: 'http://graph-writer:8080' })
    ).toBeUndefined();
    expect(
      defaultHeartbeatWriter({
        GRAPH_WRITER_URL: 'http://graph-writer:8080',
        GRAPH_WRITER_TOKEN: 'a-test-token',
      })
    ).toBeDefined();
  });
});
