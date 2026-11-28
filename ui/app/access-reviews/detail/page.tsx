'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useState, type ReactNode } from 'react';
import {
  deleteAccessReview,
  formatTimestamp,
  getAccessReview,
  getSession,
  isNotFound,
  recordAccessReviewDecision,
  updateAccessReview,
} from '@/lib/api';
import { resourceHref } from '@/lib/routes';
import { useAsyncAction, useRequest } from '@/lib/use-request';
import type { AccessReviewEntry, ReviewDecisionKind } from '@/types';
import { ErrorState, LoadingState, NotFoundState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  PRIMARY_BUTTON,
  SECONDARY_BUTTON,
  SelectField,
  Spinner,
  Table,
  Td,
  TextField,
  Th,
  TONES,
} from '@/components/ui';

const BACK = { backHref: '/access-reviews', backLabel: '← Back to access reviews' };
const TEXTAREA =
  'mt-1 block w-full resize-y rounded-md border border-gray-300 bg-white px-2.5 py-1.5 text-sm text-gray-900 shadow-xs focus:border-indigo-500 focus:outline-hidden focus:ring-2 focus:ring-indigo-500/20';
const toDateInput = (iso: string | null): string => (iso ? iso.slice(0, 10) : '');
const fromDateInput = (value: string): string | null =>
  value ? new Date(`${value}T00:00:00.000Z`).toISOString() : null;

const STATUS_TONES: Record<AccessReviewEntry['status'], string> = {
  draft: TONES.neutral,
  active: TONES.accent,
  completed: TONES.success,
};
const DECISION_TONES: Record<ReviewDecisionKind, string> = {
  approve: TONES.success,
  revoke: TONES.danger,
  abstain: TONES.neutral,
};

interface FormState {
  name: string;
  description: string;
  status: AccessReviewEntry['status'];
  dueDate: string;
  principals: string;
}

function formFrom(review: AccessReviewEntry): FormState {
  return {
    name: review.name,
    description: review.description,
    status: review.status,
    dueDate: toDateInput(review.dueAt),
    principals: review.principals.join('\n'),
  };
}

function payloadFrom(form: FormState): Record<string, unknown> {
  return {
    name: form.name.trim(),
    description: form.description,
    status: form.status,
    dueAt: fromDateInput(form.dueDate),
    principals: form.principals
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean),
  };
}

// Quick transitions reuse the record's own fields so a status change never
// silently rewrites scope or dates.
function transitionPayload(
  review: AccessReviewEntry,
  status: AccessReviewEntry['status']
): Record<string, unknown> {
  return {
    name: review.name,
    description: review.description,
    dueAt: review.dueAt,
    principals: review.principals,
    status,
  };
}

function isPast(at: string | null): boolean {
  return Boolean(at && Date.parse(at) < Date.now());
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-sm font-medium text-gray-500">{label}</dt>
      <dd className="mt-1 text-sm text-gray-900">{children}</dd>
    </div>
  );
}

export default function AccessReviewDetailPage() {
  const router = useRouter();
  const search = useSearchParams();
  const id = search.get('id') ?? '';
  const review = useRequest((signal) => getAccessReview(id, { signal }), [id], {
    enabled: Boolean(id),
  });
  const session = useRequest((signal) => getSession({ signal }), []);
  const role = session.status === 'success' ? session.data.role : null;
  const canManage = role === 'Admin' || role === 'Analyst';

  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [form, setForm] = useState<FormState | null>(null);

  const transition = useAsyncAction(async (status: AccessReviewEntry['status']) => {
    if (review.status !== 'success') return;
    await updateAccessReview(id, transitionPayload(review.data, status));
    review.reload();
  });
  const save = useAsyncAction(async () => {
    if (review.status !== 'success' || !form) return;
    await updateAccessReview(id, payloadFrom(form));
    setEditing(false);
    review.reload();
  });
  const decide = useAsyncAction(async (principalArn: string, decision: ReviewDecisionKind) => {
    await recordAccessReviewDecision(id, { principalArn, decision });
    review.reload();
  });
  const remove = useAsyncAction(async () => {
    await deleteAccessReview(id);
    router.push('/access-reviews');
  });

  if (!id) {
    return (
      <>
        <PageHeader title="Access review" {...BACK} />
        <PageBody>
          <NotFoundState title="Access review" message="No review id was given." {...BACK} />
        </PageBody>
      </>
    );
  }

  if (review.status === 'error') {
    if (isNotFound(review.error)) {
      return (
        <>
          <PageHeader title="Access review" {...BACK} />
          <PageBody>
            <NotFoundState
              title="Access review"
              message={`No review with id ${id} exists.`}
              {...BACK}
            />
          </PageBody>
        </>
      );
    }
    return (
      <>
        <PageHeader title="Access review" {...BACK} />
        <PageBody>
          <ErrorState error={review.error} onRetry={review.reload} />
        </PageBody>
      </>
    );
  }

  if (review.status !== 'success') {
    return (
      <>
        <PageHeader title="Access review" {...BACK} />
        <PageBody>
          <LoadingState label="Loading access review…" />
        </PageBody>
      </>
    );
  }

  const detail = review.data;
  const decisionByPrincipal = new Map(
    detail.decisions.map((decision) => [decision.principalArn, decision])
  );
  const set = (patch: Partial<FormState>) =>
    setForm((current) => (current ? { ...current, ...patch } : current));
  const active = detail.status === 'active';

  return (
    <>
      <PageHeader
        title={detail.name}
        description={`${detail.decided} of ${detail.principals.length} decided · updated ${formatTimestamp(detail.updatedAt)} by ${detail.updatedBy || '—'}`}
        actions={
          canManage && !editing ? (
            <>
              {detail.status === 'draft' && (
                <button
                  type="button"
                  className={PRIMARY_BUTTON}
                  disabled={transition.pending}
                  onClick={() => void transition.run('active')}
                >
                  {transition.pending && <Spinner />}
                  Start review
                </button>
              )}
              {active && (
                <button
                  type="button"
                  className={PRIMARY_BUTTON}
                  disabled={transition.pending}
                  onClick={() => void transition.run('completed')}
                >
                  {transition.pending && <Spinner />}
                  Complete review
                </button>
              )}
              <button
                type="button"
                className={SECONDARY_BUTTON}
                onClick={() => {
                  setForm(formFrom(detail));
                  setEditing(true);
                }}
              >
                Edit
              </button>
              {confirmDelete ? (
                <>
                  <button
                    type="button"
                    className={SECONDARY_BUTTON}
                    disabled={remove.pending}
                    onClick={() => void remove.run()}
                  >
                    {remove.pending && <Spinner />}
                    Really delete
                  </button>
                  <button
                    type="button"
                    className={SECONDARY_BUTTON}
                    onClick={() => setConfirmDelete(false)}
                  >
                    Cancel
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className={SECONDARY_BUTTON}
                  onClick={() => setConfirmDelete(true)}
                >
                  Delete
                </button>
              )}
            </>
          ) : undefined
        }
      />

      <PageBody>
        {transition.error !== undefined && <ErrorState error={transition.error} />}
        {remove.error !== undefined && <ErrorState error={remove.error} />}
        {editing && form ? (
          <Card title="Edit review">
            <form
              className="space-y-5"
              noValidate
              onSubmit={(event) => {
                event.preventDefault();
                if (form.name.trim() && form.principals.trim()) void save.run();
              }}
            >
              <div className="grid gap-4 sm:grid-cols-3">
                <TextField
                  label="Name"
                  maxLength={200}
                  value={form.name}
                  onChange={(event) => set({ name: event.target.value })}
                />
                <SelectField
                  label="Status"
                  value={form.status}
                  onChange={(event) =>
                    set({ status: event.target.value as AccessReviewEntry['status'] })
                  }
                >
                  <option value="draft">draft</option>
                  <option value="active">active</option>
                  <option value="completed">completed</option>
                </SelectField>
                <TextField
                  label="Due date"
                  type="date"
                  value={form.dueDate}
                  onChange={(event) => set({ dueDate: event.target.value })}
                />
              </div>
              <div>
                <label
                  className="block text-sm font-medium text-gray-700"
                  htmlFor="edit-description"
                >
                  Description
                </label>
                <textarea
                  id="edit-description"
                  rows={2}
                  maxLength={2000}
                  className={TEXTAREA}
                  value={form.description}
                  onChange={(event) => set({ description: event.target.value })}
                />
              </div>
              <div>
                <label
                  className="block text-sm font-medium text-gray-700"
                  htmlFor="edit-principals"
                >
                  Covered principals (one ARN per line)
                </label>
                <textarea
                  id="edit-principals"
                  rows={6}
                  className={TEXTAREA}
                  value={form.principals}
                  onChange={(event) => set({ principals: event.target.value })}
                />
                <p className="mt-1 text-xs text-gray-500">
                  Removing a principal also removes their recorded decision.
                </p>
              </div>
              {save.error !== undefined && <ErrorState error={save.error} />}
              <div className="flex items-center gap-3">
                <button
                  type="submit"
                  className={PRIMARY_BUTTON}
                  disabled={save.pending || !form.name.trim() || !form.principals.trim()}
                >
                  {save.pending && <Spinner />}
                  {save.pending ? 'Saving…' : 'Save changes'}
                </button>
                <button
                  type="button"
                  className={SECONDARY_BUTTON}
                  onClick={() => setEditing(false)}
                >
                  Cancel
                </button>
              </div>
            </form>
          </Card>
        ) : (
          <div className="space-y-6">
            <Card title="Campaign">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Field label="Status">
                  <Badge tone={STATUS_TONES[detail.status]}>{detail.status}</Badge>
                </Field>
                <Field label="Due">
                  <span className={isPast(detail.dueAt) ? 'font-medium text-red-700' : ''}>
                    {detail.dueAt ? formatTimestamp(detail.dueAt) : '—'}
                    {isPast(detail.dueAt) && detail.status !== 'completed' && ' — passed'}
                  </span>
                </Field>
                <Field label="Scope">{detail.principals.length} principal(s)</Field>
                <Field label="Progress">
                  {detail.decided} decided · {detail.pending} pending
                </Field>
              </div>
              {detail.description && (
                <p className="mt-4 text-sm text-gray-700">{detail.description}</p>
              )}
            </Card>

            <Card
              title={`Principals (${detail.principals.length})`}
              description={
                active && canManage
                  ? 'Record one decision per principal; decisions can change while the review is active.'
                  : detail.status === 'draft'
                    ? 'Start the review to record decisions.'
                    : 'Completed reviews are read-only; the snapshot below is the evidence.'
              }
              flush
            >
              <Table caption="Covered principals and decisions">
                <thead>
                  <tr>
                    <Th>Principal</Th>
                    <Th>Decision</Th>
                    <Th>Decided by</Th>
                    {active && canManage && <Th>Record</Th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-200">
                  {detail.principals.map((principalArn) => {
                    const decision = decisionByPrincipal.get(principalArn);
                    return (
                      <tr key={principalArn}>
                        <Td>
                          <Link
                            href={resourceHref(principalArn)}
                            className={`${LINK} font-mono text-xs`}
                          >
                            {principalArn}
                          </Link>
                        </Td>
                        <Td>
                          {decision ? (
                            <Badge tone={DECISION_TONES[decision.decision]}>
                              {decision.decision}
                            </Badge>
                          ) : (
                            <span className="text-gray-400">pending</span>
                          )}
                          {decision?.note && (
                            <span className="mt-1 block text-xs text-gray-500">
                              {decision.note}
                            </span>
                          )}
                        </Td>
                        <Td className="text-gray-500">
                          {decision
                            ? `${decision.decidedBy} · ${formatTimestamp(decision.decidedAt)}`
                            : '—'}
                        </Td>
                        {active && canManage && (
                          <Td>
                            <span className="flex flex-wrap gap-2">
                              <button
                                type="button"
                                className={SECONDARY_BUTTON}
                                disabled={decide.pending}
                                onClick={() => void decide.run(principalArn, 'approve')}
                              >
                                Approve
                              </button>
                              <button
                                type="button"
                                className={SECONDARY_BUTTON}
                                disabled={decide.pending}
                                onClick={() => void decide.run(principalArn, 'revoke')}
                              >
                                Revoke
                              </button>
                              <button
                                type="button"
                                className={SECONDARY_BUTTON}
                                disabled={decide.pending}
                                onClick={() => void decide.run(principalArn, 'abstain')}
                              >
                                Abstain
                              </button>
                            </span>
                          </Td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </Table>
              {decide.error !== undefined && (
                <div className="border-t border-gray-200 p-4">
                  <ErrorState error={decide.error} />
                </div>
              )}
            </Card>

            {detail.summary && (
              <Card
                title="Completion snapshot"
                description={`Captured by ${detail.summary.generatedBy} at ${formatTimestamp(detail.summary.generatedAt)}.`}
              >
                <div className="grid gap-4 sm:grid-cols-3 lg:grid-cols-5">
                  <Field label="Approved">{detail.summary.decisions.approve}</Field>
                  <Field label="Revoked">{detail.summary.decisions.revoke}</Field>
                  <Field label="Abstained">{detail.summary.decisions.abstain}</Field>
                  <Field label="Pending">{detail.summary.decisions.pending}</Field>
                  <Field label="Snapshotted">{detail.summary.snapshotted}</Field>
                </div>
                {detail.snapshot && (
                  <div className="mt-5">
                    <Table caption="Completion snapshot">
                      <thead>
                        <tr>
                          <Th>Principal</Th>
                          <Th>In graph</Th>
                          <Th>Label</Th>
                          <Th>Admin flag</Th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200">
                        {detail.snapshot.map((entry) => (
                          <tr key={entry.principalArn}>
                            <Td className="font-mono text-xs text-gray-900">
                              {entry.principalArn}
                            </Td>
                            <Td className="text-gray-500">{entry.exists ? 'yes' : 'no'}</Td>
                            <Td className="text-gray-500">{entry.label || '—'}</Td>
                            <Td className="text-gray-500">
                              {entry.isAdmin === null ? 'unknown' : entry.isAdmin ? 'yes' : 'no'}
                            </Td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                  </div>
                )}
              </Card>
            )}
          </div>
        )}
      </PageBody>
    </>
  );
}
