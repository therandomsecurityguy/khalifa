'use client';

import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useState, type ReactNode } from 'react';
import {
  approveResponseProposal,
  denyResponseProposal,
  formatTimestamp,
  getResponseProposal,
  getSession,
  isNotFound,
} from '@/lib/api';
import { PROPOSAL_STATUS_TONES, RESPONSE_ACTION_LABELS } from '@/lib/proposals';
import { resourceHref } from '@/lib/routes';
import { useAsyncAction, useRequest } from '@/lib/use-request';
import { ErrorState, LoadingState, NotFoundState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  PRIMARY_BUTTON,
  SECONDARY_BUTTON,
  Spinner,
  Table,
  Td,
  TextField,
  Th,
  TONES,
} from '@/components/ui';

const BACK = { backHref: '/response-proposals', backLabel: '← Back to response proposals' };

const NO_EXECUTOR_NOTE =
  'Nothing executes. This row records intent only: there is no executor for any action yet, an approved proposal still expires at the shown time, and execution requires a separately reviewed executor (docs/phase6-defend-loop.md §4).';

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-sm font-medium text-gray-500">{label}</dt>
      <dd className="mt-1 text-sm text-gray-900">{children}</dd>
    </div>
  );
}

export default function ResponseProposalDetailPage() {
  const search = useSearchParams();
  const id = search.get('id') ?? '';
  const proposal = useRequest((signal) => getResponseProposal(id, { signal }), [id], {
    enabled: Boolean(id),
  });
  const session = useRequest((signal) => getSession({ signal }), []);
  const role = session.status === 'success' ? session.data.role : null;
  const canDecide = role === 'Admin';

  const [note, setNote] = useState('');
  const decide = useAsyncAction(async (decision: 'approve' | 'deny') => {
    if (decision === 'approve') {
      await approveResponseProposal(id, note.trim());
    } else {
      await denyResponseProposal(id, note.trim());
    }
    setNote('');
    proposal.reload();
  });

  if (!id) {
    return (
      <>
        <PageHeader title="Response proposal" {...BACK} />
        <PageBody>
          <NotFoundState title="Response proposal" message="No proposal id was given." {...BACK} />
        </PageBody>
      </>
    );
  }

  if (proposal.status === 'error') {
    if (isNotFound(proposal.error)) {
      return (
        <>
          <PageHeader title="Response proposal" {...BACK} />
          <PageBody>
            <NotFoundState
              title="Response proposal"
              message={`No proposal with id ${id} exists.`}
              {...BACK}
            />
          </PageBody>
        </>
      );
    }
    return (
      <>
        <PageHeader title="Response proposal" {...BACK} />
        <PageBody>
          <ErrorState error={proposal.error} onRetry={proposal.reload} />
        </PageBody>
      </>
    );
  }

  if (proposal.status !== 'success') {
    return (
      <>
        <PageHeader title="Response proposal" {...BACK} />
        <PageBody>
          <LoadingState label="Loading response proposal…" />
        </PageBody>
      </>
    );
  }

  const detail = proposal.data;
  const decidable = detail.status === 'proposed';
  const params = Object.entries(detail.target.params);

  return (
    <>
      <PageHeader
        title={RESPONSE_ACTION_LABELS[detail.action]}
        description={NO_EXECUTOR_NOTE}
        {...BACK}
      />
      <PageBody>
        <div className="space-y-6">
          <Card title="Proposal">
            <dl className="grid gap-4 sm:grid-cols-2">
              <Field label="Status">
                <Badge tone={PROPOSAL_STATUS_TONES[detail.status]}>{detail.status}</Badge>
              </Field>
              <Field label="Expires">
                {formatTimestamp(detail.expiresAt)}
                {decidable && Date.parse(detail.expiresAt) < Date.now() && ' — passed'}
              </Field>
              <Field label="Target account">{detail.target.accountId}</Field>
              <Field label="Resource">
                <Link
                  href={resourceHref(detail.target.resourceArn)}
                  className={`${LINK} font-mono text-xs`}
                >
                  {detail.target.resourceArn}
                </Link>
              </Field>
              <Field label="Reason">{detail.reason}</Field>
              <Field label="Requested">
                {formatTimestamp(detail.requestedAt)} by {detail.requestedBy}
              </Field>
              {detail.ruleId && <Field label="Originating rule">{detail.ruleId}</Field>}
              {detail.issueId && (
                <Field label="Originating issue">
                  <Link href={`/issues/${encodeURIComponent(detail.issueId)}`} className={LINK}>
                    {detail.issueId}
                  </Link>
                </Field>
              )}
            </dl>
            {params.length > 0 && (
              <div className="mt-4 border-t border-gray-200 pt-4">
                <p className="text-sm font-medium text-gray-500">Parameters</p>
                <dl className="mt-1 grid gap-2 sm:grid-cols-2">
                  {params.map(([key, value]) => (
                    <div key={key} className="font-mono text-xs text-gray-700">
                      {key}: {value}
                    </div>
                  ))}
                </dl>
              </div>
            )}
          </Card>

          <Card title="Decision">
            {decidable && canDecide && (
              <div className="space-y-4">
                <TextField
                  label="Note (optional)"
                  maxLength={500}
                  placeholder="Verified with the owner; key is superseded."
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                />
                {decide.error !== undefined && <ErrorState error={decide.error} />}
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    className={PRIMARY_BUTTON}
                    disabled={decide.pending}
                    onClick={() => void decide.run('approve')}
                  >
                    {decide.pending && <Spinner />}
                    Approve
                  </button>
                  <button
                    className={SECONDARY_BUTTON}
                    disabled={decide.pending}
                    onClick={() => void decide.run('deny')}
                  >
                    Deny
                  </button>
                </div>
                <p className="text-xs text-gray-500">
                  An approval or denial is recorded exactly once — the decision cannot be changed
                  afterwards, and it does not execute anything.
                </p>
              </div>
            )}
            {decidable && !canDecide && (
              <p className="text-sm text-gray-600">
                Admin approval required. Proposals are approved or denied once by an Admin, with an
                optional note; approvals record intent only — nothing executes.
              </p>
            )}
            {detail.status === 'expired' && (
              <p className="text-sm text-gray-600">
                Expired — proposals past their expiry cannot be approved or denied. Record a new
                proposal if the action is still warranted.
              </p>
            )}
            {(detail.status === 'approved' || detail.status === 'denied') && (
              <dl className="grid gap-4 sm:grid-cols-2">
                <Field label="Decided">
                  {detail.decidedAt ? formatTimestamp(detail.decidedAt) : '—'} by{' '}
                  {detail.decidedBy ?? '—'}
                </Field>
                <Field label="Decision note">{detail.decisionNote ?? '—'}</Field>
                <Field label="Expires">
                  {formatTimestamp(detail.expiresAt)}
                  {' — an approved proposal still expires; nothing executes.'}
                </Field>
              </dl>
            )}
          </Card>

          {(detail.status === 'executing' || detail.executedAt !== null) && (
            <Card title="Execution">
              {detail.status === 'executing' ? (
                <p className="text-sm text-gray-600">
                  Executing — the worker claimed this proposal; the outcome will appear here and on
                  the alert channel. If it stays claimed, the attempt was interrupted; re-propose if
                  the action is still warranted.
                </p>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-3">
                    <Badge tone={PROPOSAL_STATUS_TONES[detail.status]}>{detail.status}</Badge>
                    <span className="text-sm text-gray-600">
                      finished {detail.executedAt ? formatTimestamp(detail.executedAt) : 'unknown'}
                      {detail.result?.verified === true && ' — post-verified'}
                      {detail.result?.verified === 'unavailable' &&
                        ' — executed, verification unavailable (alerted distinctly)'}
                    </span>
                  </div>
                  <dl className="grid gap-4 sm:grid-cols-2">
                    <Field label="Key status after">
                      {detail.result?.statusAfter ?? 'unknown'}
                    </Field>
                    <Field label="Key status before">{detail.result?.statusBefore ?? '—'}</Field>
                    {detail.result?.lastUsedAt && (
                      <Field label="Last used">
                        {formatTimestamp(detail.result.lastUsedAt)}
                        {detail.result.lastUsedService ? ` (${detail.result.lastUsedService})` : ''}
                      </Field>
                    )}
                    {detail.result?.reason && <Field label="Reason">{detail.result.reason}</Field>}
                  </dl>
                  {detail.rollbackNote && (
                    <p className="text-xs text-gray-500">Rollback: {detail.rollbackNote}</p>
                  )}
                </div>
              )}
            </Card>
          )}

          <Card title="Verification">
            {detail.verification === null ? (
              <p className="text-sm text-gray-600">
                Not verified yet — the response executor (verify mode) records a graph pre-check
                once it runs. It never mutates anything: execution ships separately and re-checks
                freshness live before acting.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-3">
                  <Badge
                    tone={detail.verification.outcome === 'ready' ? TONES.success : TONES.warning}
                  >
                    {detail.verification.outcome}
                  </Badge>
                  <span className="text-sm text-gray-600">
                    checked {formatTimestamp(detail.verification.checkedAt)} (source:{' '}
                    {detail.verification.source || 'unknown'})
                  </span>
                </div>
                {detail.verification.reasons.length > 0 && (
                  <ul className="list-disc space-y-1 pl-5 text-sm text-gray-700">
                    {detail.verification.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                )}
                <p className="text-xs text-gray-500">
                  A pre-check only: nothing executes from a verification, and execution re-verifies
                  against live AWS (key still Active, same user, not the last Active key) before
                  acting.
                </p>
              </div>
            )}
          </Card>

          <Card title="History" flush>
            <Table caption="Proposal status history">
              <thead>
                <tr>
                  <Th>Status</Th>
                  <Th>At</Th>
                  <Th>By</Th>
                  <Th>Note</Th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {detail.statusHistory.map((entry, index) => (
                  <tr key={`${entry.status}-${index}`}>
                    <Td>
                      <Badge tone={PROPOSAL_STATUS_TONES[entry.status]}>{entry.status}</Badge>
                    </Td>
                    <Td className="text-gray-500">{formatTimestamp(entry.at)}</Td>
                    <Td className="text-gray-600">{entry.by}</Td>
                    <Td className="text-gray-600">{entry.note || '—'}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Card>
        </div>
      </PageBody>
    </>
  );
}
