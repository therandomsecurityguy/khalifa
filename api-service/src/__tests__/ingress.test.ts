import type { GraphVertex } from '../types';
import { ingressFromHeartbeat, ingressStatement } from '../services/ingress';

const heartbeat = (props: Record<string, unknown>): GraphVertex => ({
  id: 'arn:aws:khalifa:us-west-2:111122223333:detection-ingress/heartbeat',
  label: 'DetectionIngressHeartbeat',
  properties: props,
});

describe('ingressFromHeartbeat', () => {
  it('states the scheduled-cadence fallback when no heartbeat exists', () => {
    const statement = ingressFromHeartbeat(null, new Date('2026-11-29T12:00:00Z'));
    expect(statement).toMatchObject({
      enabled: false,
      sources: [],
      lastEventAt: null,
      lagSeconds: null,
    });
    expect(statement.note).toContain('scheduled cadence');
    expect(statement.note).toContain('nothing about the data is missing');
  });

  it('reports an enabled ingress with its sources and recency', () => {
    const statement = ingressFromHeartbeat(
      heartbeat({ sources: 'securityhub', last_event_at: '2026-11-29T11:55:00.000Z' }),
      new Date('2026-11-29T12:00:00Z')
    );
    expect(statement).toEqual({
      enabled: true,
      sources: ['securityhub'],
      lastEventAt: '2026-11-29T11:55:00.000Z',
      lagSeconds: 300,
      note: 'Ingress last recorded a finding event 5m ago; findings already collected are re-evaluated within minutes of their events.',
    });
  });

  it('says "no event yet" rather than "none happened" without a recorded event', () => {
    const statement = ingressFromHeartbeat(
      heartbeat({ sources: 'securityhub', last_event_at: '' }),
      new Date('2026-11-29T12:00:00Z')
    );
    expect(statement).toMatchObject({ enabled: true, lastEventAt: null, lagSeconds: null });
    expect(statement.note).toContain('has not recorded a finding event yet');
  });

  it('treats an unparseable event time as unknown, never as fresh', () => {
    const statement = ingressFromHeartbeat(
      heartbeat({ last_event_at: 'not-a-time' }),
      new Date('2026-11-29T12:00:00Z')
    );
    expect(statement).toMatchObject({ lastEventAt: null, lagSeconds: null });
  });

  it('formats multi-hour lag in hours', () => {
    const statement = ingressFromHeartbeat(
      heartbeat({ last_event_at: '2026-11-29T02:00:00.000Z' }),
      new Date('2026-11-29T12:00:00Z')
    );
    expect(statement.note).toContain('10h ago');
  });
});

describe('ingressStatement', () => {
  it('reads the heartbeat through the client', async () => {
    const client = {
      getDetectionIngressHeartbeat: jest
        .fn()
        .mockResolvedValue(heartbeat({ sources: 'securityhub', last_event_at: '' })),
    };
    await expect(ingressStatement(client)).resolves.toMatchObject({ enabled: true });
  });

  it('degrades to a stated read failure, never a failed response', async () => {
    const client = {
      getDetectionIngressHeartbeat: jest.fn().mockRejectedValue(new Error('denied')),
    };
    const statement = await ingressStatement(client);
    expect(statement).toMatchObject({ enabled: false, lastEventAt: null, lagSeconds: null });
    expect(statement.note).toContain('could not be read');
  });
});
