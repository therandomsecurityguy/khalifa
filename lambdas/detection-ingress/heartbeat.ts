import { createHttpGraphWriter } from '../shared/graph-writer-client';
import type { GraphWriter } from '../shared/graph-batch-writer';
import type { GraphNode } from '../shared/types';

// The detection-ingress heartbeat (Phase 6 slice 6a-3): one small vertex the
// worker rewrites so the API surfaces can state whether ingress is on, which
// sources feed it, and how recent its last event was — the same read pattern
// as the shadow-AI coverage block. It carries only operational timestamps; no
// event content, no findings, no resource data ever lands in it. Writes are
// best-effort: a failed heartbeat is counted and logged, never allowed to
// break event processing.

export const HEARTBEAT_MIN_INTERVAL_MS = 10_000;

export interface HeartbeatState {
  startedAt: string;
  /** Last received event time as recorded; null when none was seen. */
  lastEventAt: string | null;
  updatedAt: string;
}

export function heartbeatNode(environment: NodeJS.ProcessEnv, state: HeartbeatState): GraphNode {
  const region = environment.AWS_REGION?.trim() || 'us-east-1';
  const accountId = environment.HOME_ACCOUNT_ID?.trim() || '';
  const id = `arn:aws:khalifa:${region}:${accountId}:detection-ingress/heartbeat`;
  return {
    id,
    label: 'DetectionIngressHeartbeat',
    observedAt: state.updatedAt,
    properties: {
      id: 'heartbeat',
      arn: id,
      account_id: accountId,
      region,
      service: 'detection-ingress',
      sources: 'securityhub',
      started_at: state.startedAt,
      // Empty means "no event recorded yet" — never "none happened", which
      // the consumers' notes state explicitly.
      last_event_at: state.lastEventAt ?? '',
      updated_at: state.updatedAt,
    },
  };
}

/**
 * The graph writer the heartbeat uses when the environment provides one.
 * Absent URL or token leaves the heartbeat off (direct invocations, tests);
 * validateRuntime requires both for the shipped workload.
 */
export function defaultHeartbeatWriter(environment: NodeJS.ProcessEnv): GraphWriter | undefined {
  const url = environment.GRAPH_WRITER_URL?.trim();
  const token = environment.GRAPH_WRITER_TOKEN;
  if (!url || !token) return undefined;
  return createHttpGraphWriter(url, 30_000, undefined, token, {
    attempts: 3,
    delayMs: 1_000,
  });
}
