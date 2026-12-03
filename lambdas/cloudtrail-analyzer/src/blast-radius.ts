import type { GraphSubmitter } from '../../shared/graph-scan';

/**
 * CIEM blast radius for the principals the analyzer sees in CloudTrail, read
 * from the graph the policy evaluator keeps current. Joint scoring multiplies
 * a deviation by it, so a deviating principal that is admin — or can escalate
 * to one — ranks above a deviating principal that is not.
 *
 * Fail-soft by design: when the graph cannot be read or a principal is not in
 * it, the radius is 'unknown' (a documented middle weight), never a silent
 * 'none' that would flatten the ranking.
 */
export type BlastRadius = 'escalates' | 'admin' | 'none' | 'unknown';

export const BLAST_RADIUS_WEIGHTS: Record<BlastRadius, number> = {
  escalates: 1,
  admin: 1,
  unknown: 0.75,
  none: 0.5,
};

const ASSUMED_ROLE = /^arn:aws:sts::(\d{12}):assumed-role\/([^/]+)\/[^/]+$/;
const ROLE_ARN = /^arn:aws:iam::(\d{12}):role\/(?:.*\/)?([^/]+)$/;
const USER_ARN = /^arn:aws:iam::(\d{12}):user\/[A-Za-z0-9+=,.@_/-]+$/;
const CHUNK = 50;

// The principal vertex id the collector would have written: an STS session
// resolves to its role, a role loses its path, a user is itself. Anything
// else (root, federated identities) has no principal vertex.
export function principalVertexId(arn: string): string | undefined {
  const assumedRole = ASSUMED_ROLE.exec(arn);
  if (assumedRole) return `arn:aws:iam::${assumedRole[1]}:role/${assumedRole[2]}`;
  const role = ROLE_ARN.exec(arn);
  if (role) return `arn:aws:iam::${role[1]}:role/${role[2]}`;
  return USER_ARN.test(arn) ? arn : undefined;
}

interface GraphRow {
  id: string;
  admin: boolean;
  escalates: boolean;
}

function rowValue(row: unknown, key: string): unknown {
  if (row instanceof Map) return row.get(key);
  return (row as Record<string, unknown> | null)?.[key];
}

function parseRow(row: unknown): GraphRow | null {
  const id = rowValue(row, 'id');
  if (typeof id !== 'string') return null;
  return {
    id,
    admin: rowValue(row, 'admin') === true,
    escalates: Number(rowValue(row, 'escalates') ?? 0) > 0,
  };
}

export async function fetchBlastRadii(
  submitter: GraphSubmitter,
  principalArns: string[]
): Promise<Map<string, BlastRadius>> {
  const byPrincipalArn = new Map<string, BlastRadius>();
  const byVertexId = new Map<string, string>();
  for (const arn of principalArns) {
    const vertexId = principalVertexId(arn);
    if (vertexId) byVertexId.set(vertexId, arn);
  }

  const vertexIds = [...byVertexId.keys()];
  for (let i = 0; i < vertexIds.length; i += CHUNK) {
    const chunk = vertexIds.slice(i, i + CHUNK);
    const ids = chunk.map((id) => `'${id}'`).join(', ');
    const rows = await submitter.submit(
      `g.V().hasId(within(${ids})).hasLabel(within('IamRole', 'IamUser'))` +
        `.project('id', 'admin', 'escalates').by(T.id)` +
        `.by(coalesce(values('is_admin'), constant(false)))` +
        `.by(outE('CAN_ESCALATE_TO').has('risk_level', within('critical', 'high')).count())`
    );
    for (const raw of toArray(rows)) {
      const parsed = parseRow(raw);
      if (!parsed) continue;
      const arn = byVertexId.get(parsed.id);
      if (!arn) continue;
      byPrincipalArn.set(arn, parsed.escalates ? 'escalates' : parsed.admin ? 'admin' : 'none');
    }
  }

  for (const arn of principalArns) {
    if (!byPrincipalArn.has(arn)) byPrincipalArn.set(arn, 'unknown');
  }
  return byPrincipalArn;
}

function toArray(result: unknown): unknown[] {
  if (result && typeof (result as { toArray?: () => unknown[] }).toArray === 'function') {
    return (result as { toArray: () => unknown[] }).toArray();
  }
  return Array.isArray(result) ? result : [];
}
