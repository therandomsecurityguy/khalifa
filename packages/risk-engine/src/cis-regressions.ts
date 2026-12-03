import { createHash } from 'node:crypto';
import { PublishCommand, SNSClient } from '@aws-sdk/client-sns';
import type { ExceptionIndex } from './cis-exceptions';
import type { ReconciliationRecord, ShControlFinding } from './cis-reconciliation';
import { SECURITY_HUB_CIS_V3_REQUIREMENT } from './securityhub-cis-v3';

/**
 * CIS regressions: a Security Hub finding that fails now and did not in the
 * previous run, e.g. someone re-opened a security group to the world. Each
 * record keeps a short hash of every failing finding, and a STALE record
 * carries the last one forward, so an outage never forgets what was failing.
 *
 * Not a regression:
 * - a finding in an account the previous run had no findings for (a newly
 *   onboarded account would otherwise report everything at once);
 * - a finding that only went NOT_AVAILABLE or evaluated nothing for a while: it
 *   stays in the failing set until Security Hub passes it or drops it, so the
 *   flapping does not alert twice;
 * - anything at all on the first run with no previous failing set.
 */

export type RegressionReason = 'NEW_FAILURE' | 'EXCEPTION_EXPIRED';

export interface Regression {
  requirement: string;
  control: string;
  accountId: string;
  region: string;
  resourceId: string | null;
  reason: RegressionReason;
}

/** Regressions kept on one record; the count is always exact. */
export const MAX_REGRESSIONS_RECORDED = 100;

/** 48 bits of SHA-256: no collisions at the org's few thousand findings. */
export function findingKey(f: ShControlFinding): string {
  return createHash('sha256')
    .update(`${f.controlId}|${f.accountId}|${f.region}|${f.resourceId ?? ''}`)
    .digest('hex')
    .slice(0, 12);
}

export interface RegressionResult {
  /** Failing findings this run, plus earlier ones that are only unsettled now. */
  failingFindingKeys: string[];
  securityHubAccounts: string[];
  /** generatedAt of the record compared against, or null when nothing was. */
  regressionBaseline: string | null;
  regressionCount: number;
  regressions: Regression[];
}

/**
 * `status` is the finding's effective status: FAILED (not excepted), EXCEPTED,
 * PASSED, NO_DATA or NOT_EVALUATED.
 */
export function detectRegressions(
  findings: ShControlFinding[],
  status: (f: ShControlFinding) => string,
  previous: ReconciliationRecord | null,
  exceptions: ExceptionIndex
): RegressionResult {
  const baseline = Array.isArray(previous?.failingFindingKeys) ? previous : null;
  const before = new Set(baseline?.failingFindingKeys ?? []);
  const knownAccounts = new Set(baseline?.securityHubAccounts ?? []);
  const failing = new Set<string>();
  const accounts = new Set<string>();
  const regressions: Regression[] = [];
  for (const f of findings) {
    const requirement = SECURITY_HUB_CIS_V3_REQUIREMENT[f.controlId];
    if (!requirement) continue;
    accounts.add(f.accountId);
    const key = findingKey(f);
    const s = status(f);
    if (s === 'NO_DATA' || s === 'NOT_EVALUATED') {
      if (before.has(key)) failing.add(key);
      continue;
    }
    if (s !== 'FAILED') continue;
    // A control can report the same resource twice (e.g. two standards ARNs).
    if (failing.has(key)) continue;
    failing.add(key);
    if (!baseline || before.has(key) || !knownAccounts.has(f.accountId)) continue;
    regressions.push({
      requirement,
      control: f.controlId,
      accountId: f.accountId,
      region: f.region,
      resourceId: f.resourceId ?? null,
      reason: exceptions.expiredFor(f.controlId, f.resourceId)
        ? 'EXCEPTION_EXPIRED'
        : 'NEW_FAILURE',
    });
  }
  regressions.sort(
    (a, b) =>
      a.requirement.localeCompare(b.requirement, undefined, { numeric: true }) ||
      a.accountId.localeCompare(b.accountId) ||
      a.region.localeCompare(b.region) ||
      (a.resourceId ?? '').localeCompare(b.resourceId ?? '')
  );
  return {
    failingFindingKeys: [...failing].sort(),
    securityHubAccounts: [...accounts].sort(),
    regressionBaseline: baseline?.generatedAt ?? null,
    regressionCount: regressions.length,
    regressions: regressions.slice(0, MAX_REGRESSIONS_RECORDED),
  };
}

export type RegressionNotifier = (record: ReconciliationRecord) => Promise<void>;

const LISTED_IN_SUBJECT = 3;

/**
 * Publishes one message per run with regressions, or with requirements that
 * started failing, to Khalifa's issues topic. Tagged kind=cis-regression so
 * issue consumers can tell it apart.
 */
export function snsRegressionNotifier(
  topicArn: string,
  client: Pick<SNSClient, 'send'> = new SNSClient({ region: process.env.AWS_REGION || 'us-east-1' })
): RegressionNotifier {
  return async (record) => {
    const count = record.regressionCount ?? 0;
    const newlyFailing = record.newlyFailing ?? [];
    if (record.status !== 'OK' || (count === 0 && newlyFailing.length === 0)) return;
    const requirements = [...new Set((record.regressions ?? []).map((r) => r.requirement))];
    const subject =
      `[khalifa] CIS regression: ${count} new failing finding(s)` +
      (requirements.length
        ? ` in ${requirements.slice(0, LISTED_IN_SUBJECT).join(', ')}` +
          (requirements.length > LISTED_IN_SUBJECT ? ' and more' : '')
        : '');
    await client.send(
      new PublishCommand({
        TopicArn: topicArn,
        Subject: subject.slice(0, 100),
        Message: JSON.stringify(
          {
            kind: 'cis-regression',
            generatedAt: record.generatedAt,
            comparedWith: record.regressionBaseline,
            regressionCount: count,
            newlyFailing,
            regressions: record.regressions ?? [],
            uiUrl: process.env.UI_BASE_URL
              ? `${process.env.UI_BASE_URL}/compliance/blockers`
              : undefined,
          },
          null,
          2
        ),
        MessageAttributes: {
          kind: { DataType: 'String', StringValue: 'cis-regression' },
        },
      })
    );
  };
}
