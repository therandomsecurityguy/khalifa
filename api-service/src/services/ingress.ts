import type { GraphVertex, IngressStatement } from '../types';

// The detection-ingress coverage statement (Phase 6 §3.4): whether ingress is
// on, which sources feed it, when its last event arrived, and how stale that
// makes it — read from the worker's heartbeat vertex. Every surface that shows
// this states the fallback explicitly: with ingress off, findings are
// evaluated at the scheduled cadence; nothing about the data is wrong, it
// just appears later.
export type { IngressStatement };

const OFF_NOTE =
  'Detection ingress is not configured (or its worker has never connected), so findings are evaluated at the scheduled cadence — nothing about the data is missing, it just appears later.';
const READ_FAILURE_NOTE = 'Ingress state could not be read, so this statement is unavailable.';

function text(value: unknown): string {
  return typeof value === 'string'
    ? value
    : value === undefined || value === null
      ? ''
      : String(value);
}

function describeLag(lagSeconds: number): string {
  if (lagSeconds < 120) return `${lagSeconds}s`;
  if (lagSeconds < 7_200) return `${Math.round(lagSeconds / 60)}m`;
  return `${Math.round(lagSeconds / 3_600)}h`;
}

export function ingressFromHeartbeat(
  vertex: GraphVertex | null,
  now: Date = new Date()
): IngressStatement {
  if (!vertex) {
    return { enabled: false, sources: [], lastEventAt: null, lagSeconds: null, note: OFF_NOTE };
  }

  const properties = vertex.properties ?? {};
  const sources = text(properties.sources)
    .split(',')
    .map((source) => source.trim())
    .filter(Boolean);
  const lastEventRaw = text(properties.last_event_at);
  const lastEventAt =
    lastEventRaw && Number.isFinite(Date.parse(lastEventRaw)) ? lastEventRaw : null;
  const lagSeconds =
    lastEventAt === null
      ? null
      : Math.max(0, Math.round((now.getTime() - Date.parse(lastEventAt)) / 1_000));

  const note =
    lastEventAt === null
      ? 'Ingress is connected but has not recorded a finding event yet, so evaluation stays on the scheduled cadence.'
      : `Ingress last recorded a finding event ${describeLag(lagSeconds as number)} ago; findings already collected are re-evaluated within minutes of their events.`;

  return { enabled: true, sources, lastEventAt, lagSeconds, note };
}

// Failure-tolerant by construction, like graph coverage: an unreadable graph
// is a stated read failure, never a failed response.
export async function ingressStatement(
  client: { getDetectionIngressHeartbeat(): Promise<GraphVertex | null> },
  now: Date = new Date()
): Promise<IngressStatement> {
  try {
    return ingressFromHeartbeat(await client.getDetectionIngressHeartbeat(), now);
  } catch {
    return {
      enabled: false,
      sources: [],
      lastEventAt: null,
      lagSeconds: null,
      note: READ_FAILURE_NOTE,
    };
  }
}
