import { formatTimestamp } from '@/lib/api';
import type {
  ComplianceExceptionStatus,
  PublishBlock,
  TrustCenterControl,
  TrustCenterRequirement,
  TrustCenterStatus,
} from '@/types';
import { Tooltip } from './tooltip';
import { Badge, Card, StatusBadge, SummaryTile, TONES } from './ui';

// The trust-center side of the compliance pages (GET /compliance/reconciliation/status).
// Security Hub decides what is published; Khalifa's own status is shown beside it.

/** Frameworks the trust center publishes, and so the pages that show its columns. */
export const TRUST_CENTER_FRAMEWORKS = ['CIS_AWS_FOUNDATIONS', 'SOC2', 'ISO27001'] as const;

export function isTrustCenterFramework(framework: string): boolean {
  return (TRUST_CENTER_FRAMEWORKS as readonly string[]).includes(framework);
}

const PUBLISHED_STATES: readonly string[] = ['PASS', 'FAIL', 'EXCEPTION'];

const STATE_TONES: Record<string, string> = {
  PASS: TONES.status.PASS,
  FAIL: TONES.status.FAIL,
  EXCEPTION: TONES.warning,
  MANUAL: TONES.status.MANUAL,
};

const STATE_LABELS: Record<string, string> = {
  PASS: 'Published: pass',
  FAIL: 'Published: fail',
  EXCEPTION: 'Published: exception',
  BLOCKED: 'Not published',
  NOT_PUBLISHABLE: 'Not published',
  NO_RESULT: 'No result',
  MANUAL: 'Manual',
  NOT_EVALUATED: 'Not evaluated',
  NOT_APPLICABLE: 'N/A',
};

/** The state badge; with `detail`, hovering or focusing it shows the full reason. */
export function TrustCenterBadge({ state, detail }: { state: string; detail?: string | null }) {
  const badge = (
    <Badge tone={STATE_TONES[state] ?? TONES.neutral}>
      {STATE_LABELS[state] ?? state}
      {detail && (
        <span aria-hidden="true" className="ml-1 opacity-70">
          ⓘ
        </span>
      )}
    </Badge>
  );
  return detail ? <Tooltip content={detail}>{badge}</Tooltip> : badge;
}

function blockLabel(block: PublishBlock, control: TrustCenterControl): string {
  switch (block) {
    case 'NOT_ALLOWLISTED':
      return 'not on the publish allowlist';
    case 'NO_SECURITY_HUB_RESULT':
      return 'no Security Hub result';
    case 'SECURITY_HUB_NO_DATA':
      return 'Security Hub is missing data somewhere';
    case 'NOT_STABLE_LONG_ENOUGH':
      return `stable for ${control.stableDays ?? 0} day(s), not long enough yet`;
  }
}

/** One line on why a control is not simply published as passing, or null. */
export function controlReason(control: TrustCenterControl): string | null {
  const parts: string[] = [];
  if (control.state === 'NO_RESULT') {
    parts.push(
      control.source === 'CIS'
        ? 'no Security Hub control or no reconciliation record'
        : 'no baseline result'
    );
  }
  for (const block of control.blockedBy ?? []) parts.push(blockLabel(block, control));
  if (control.currentStatus === 'FAIL' && control.state !== 'FAIL') parts.push('failing now');
  const failing = control.failing ?? [];
  if (failing.length > 0) {
    const findings = failing.reduce((sum, account) => sum + account.findings, 0);
    parts.push(`fails in ${failing.length} account(s), ${findings} finding(s)`);
  }
  if ((control.exceptionIds ?? []).length > 0) {
    parts.push(`excepted by ${control.exceptionIds!.join(', ')}`);
  }
  if ((control.disagreements ?? 0) > 0) {
    parts.push(`Khalifa disagrees in ${control.disagreements} account/region(s)`);
  }
  return parts.length > 0 ? parts.join('; ') : null;
}

/** The trust-center state of a requirement on a framework page, if it has one. */
export function trustCenterRow(
  data: TrustCenterStatus,
  framework: string,
  id: string
): { state: string; reason: string | null; securityHub?: string | null } | null {
  if (framework === 'CIS_AWS_FOUNDATIONS') {
    const control = data.cis.find((c) => c.id === id);
    if (!control)
      return { state: 'NO_RESULT', reason: 'no Security Hub control', securityHub: null };
    return {
      state: control.state,
      reason: controlReason(control),
      securityHub: control.currentStatus,
    };
  }
  const requirement = data.requirements.find(
    (r) => r.framework === framework && r.requirement === id
  );
  if (!requirement) return null;
  const held = requirement.controls.filter((c) => !PUBLISHED_STATES.includes(c.state));
  return {
    state: requirement.status,
    reason:
      requirement.status === 'BLOCKED' ? `held back by ${held.map((c) => c.id).join(', ')}` : null,
  };
}

function FailingList({ control }: { control: TrustCenterControl }) {
  const failing = control.failing ?? [];
  if (failing.length === 0) return null;
  return (
    <details className="mt-1 text-xs text-gray-600">
      <summary className="cursor-pointer">Where it fails</summary>
      <ul className="mt-1 space-y-0.5">
        {failing.map((account) => (
          <li key={account.accountId} className="tabular-nums">
            {account.accountId}: {account.regions.join(', ')}
            {account.findings > 0 ? ` (${account.findings} finding(s))` : ''}
          </li>
        ))}
      </ul>
    </details>
  );
}

/** The trust-center card on a CIS requirement's page. */
export function CisTrustCenterCard({ control }: { control: TrustCenterControl | undefined }) {
  return (
    <Card title="Trust center">
      {!control ? (
        <p className="text-sm text-gray-600">
          Security Hub has no control for this requirement, so the trust center cannot publish it.
        </p>
      ) : (
        <dl className="space-y-2 text-sm" data-testid="cis-trust-center">
          <div className="flex flex-wrap items-center gap-2">
            <dt className="w-28 text-gray-500">Published</dt>
            <dd>
              <TrustCenterBadge state={control.state} />
            </dd>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <dt className="w-28 text-gray-500">Security Hub</dt>
            <dd>{control.currentStatus ? <StatusBadge status={control.currentStatus} /> : '—'}</dd>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <dt className="w-28 text-gray-500">Khalifa</dt>
            <dd>{control.khalifaStatus ? <StatusBadge status={control.khalifaStatus} /> : '—'}</dd>
          </div>
          {controlReason(control) && <p className="text-gray-600">{controlReason(control)}</p>}
          <FailingList control={control} />
        </dl>
      )}
    </Card>
  );
}

/** The trust-center card on a SOC 2 or ISO 27001 requirement's page. */
export function MappedTrustCenterCard({
  requirement,
}: {
  requirement: TrustCenterRequirement | undefined;
}) {
  if (!requirement) return null;
  return (
    <Card title="Trust center">
      <div className="mb-3 flex items-center gap-2">
        <TrustCenterBadge state={requirement.status} />
        <span className="text-sm text-gray-600">Published only when every cited control is.</span>
      </div>
      <ul className="space-y-2 text-sm">
        {requirement.controls.map((control) => (
          <li key={control.id} data-testid="trust-center-control">
            <div className="flex flex-wrap items-center gap-2">
              <TrustCenterBadge state={control.state} />
              <span className="font-medium text-gray-900">
                {control.source === 'CIS' ? `CIS ${control.id}` : control.id}
              </span>
              <span className="text-gray-600">{control.title}</span>
            </div>
            {controlReason(control) && (
              <div className="mt-0.5 text-xs text-gray-600">{controlReason(control)}</div>
            )}
            <FailingList control={control} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

const EXCEPTION_TONES: Record<ComplianceExceptionStatus['state'], string> = {
  ACTIVE: TONES.status.PASS,
  EXPIRING_SOON: TONES.warning,
  EXPIRED: TONES.status.FAIL,
  UNUSED: TONES.neutral,
};

/** The trust-center section of the compliance overview. */
export function TrustCenterSummary({ data }: { data: TrustCenterStatus }) {
  const published = (r: { state?: string; status?: string }) =>
    PUBLISHED_STATES.includes((r.state ?? r.status)!);
  const all = [
    ...data.cis.map((c) => c.state),
    ...data.requirements.map((r) => r.status as string),
  ];
  const count = (state: string) => all.filter((s) => s === state).length;
  return (
    <section className="space-y-4" aria-label="Trust center">
      <h2 className="text-xl font-semibold text-gray-900">Trust center</h2>
      {data.status !== 'OK' && (
        <div className={`rounded-md px-4 py-3 text-sm ${TONES.warning}`} role="status">
          {data.status === 'MISSING'
            ? 'No reconciliation record yet, so nothing is published.'
            : `The latest reconciliation record (${formatTimestamp(data.generatedAt ?? undefined)}) is stale, so nothing is published.`}
        </div>
      )}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <SummaryTile label="Published, passing" value={count('PASS')} tone="success" />
        <SummaryTile label="Published, failing" value={count('FAIL')} tone="danger" />
        <SummaryTile label="With exceptions" value={count('EXCEPTION')} tone="warning" />
        <SummaryTile
          label="Not published"
          value={
            data.cis.filter((c) => !published(c)).length +
            data.requirements.filter((r) => !published(r)).length
          }
          hint="CIS, SOC 2 and ISO 27001; see each framework"
        />
        <SummaryTile
          label="New failures"
          value={data.regressionCount}
          tone={data.regressionCount > 0 ? 'danger' : 'neutral'}
        />
      </div>
      <RegressionsCard data={data} />
      <ExceptionsCard exceptions={data.exceptions} />
    </section>
  );
}

function RegressionsCard({ data }: { data: TrustCenterStatus }) {
  if (data.regressionCount === 0 && data.newlyFailing.length === 0) return null;
  return (
    <Card flush>
      <div className="border-b border-gray-200 px-4 py-3">
        <h3 className="text-lg font-semibold text-gray-900">
          New failures since {formatTimestamp(data.regressionBaseline ?? undefined)}
        </h3>
        {data.newlyFailing.length > 0 && (
          <p className="mt-1 text-sm text-red-700">
            Now failing after passing: CIS {data.newlyFailing.join(', ')}
          </p>
        )}
        {data.regressionCount > data.regressions.length && (
          <p className="mt-1 text-xs text-gray-600">
            Showing {data.regressions.length} of {data.regressionCount}.
          </p>
        )}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-200 text-left text-xs font-medium text-gray-500">
              <th className="px-4 py-2">CIS</th>
              <th className="px-4 py-2">Control</th>
              <th className="px-4 py-2">Account</th>
              <th className="px-4 py-2">Region</th>
              <th className="px-4 py-2">Resource</th>
              <th className="px-4 py-2">Why</th>
            </tr>
          </thead>
          <tbody>
            {data.regressions.map((r, index) => (
              <tr
                key={`${r.control}-${r.accountId}-${r.region}-${r.resourceId ?? index}`}
                className="border-b border-gray-100 last:border-0"
                data-testid="regression-row"
              >
                <td className="px-4 py-2">{r.requirement}</td>
                <td className="px-4 py-2">{r.control}</td>
                <td className="px-4 py-2 tabular-nums">{r.accountId}</td>
                <td className="px-4 py-2">{r.region}</td>
                <td className="px-4 py-2 [overflow-wrap:anywhere]">{r.resourceId ?? '—'}</td>
                <td className="px-4 py-2">
                  {r.reason === 'EXCEPTION_EXPIRED' ? 'exception expired' : 'new failure'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function ExceptionsCard({ exceptions }: { exceptions: ComplianceExceptionStatus[] }) {
  if (exceptions.length === 0) return null;
  return (
    <Card flush>
      <div className="border-b border-gray-200 px-4 py-3">
        <h3 className="text-lg font-semibold text-gray-900">Accepted exceptions</h3>
        <p className="mt-1 text-xs text-gray-600">
          Changed by pull request to the deployment&apos;s reconciliation.exceptions.
        </p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-200 text-left text-xs font-medium text-gray-500">
              <th className="px-4 py-2">Id</th>
              <th className="px-4 py-2">CIS</th>
              <th className="px-4 py-2">Resource</th>
              <th className="px-4 py-2">Owner</th>
              <th className="px-4 py-2">Expires</th>
              <th className="px-4 py-2">State</th>
            </tr>
          </thead>
          <tbody>
            {exceptions.map((e) => (
              <tr
                key={e.id}
                className="border-b border-gray-100 last:border-0"
                data-testid="exception-row"
              >
                <td className="px-4 py-2 font-medium">{e.id}</td>
                <td className="px-4 py-2">
                  {e.requirement} ({e.control})
                </td>
                <td className="px-4 py-2 [overflow-wrap:anywhere]">{e.resource}</td>
                <td className="px-4 py-2">{e.owner}</td>
                <td className="px-4 py-2 tabular-nums">{e.expiresOn}</td>
                <td className="px-4 py-2">
                  <Badge tone={EXCEPTION_TONES[e.state]}>
                    {e.state === 'EXPIRING_SOON' ? 'expiring soon' : e.state.toLowerCase()}
                  </Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
