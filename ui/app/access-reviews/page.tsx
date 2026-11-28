'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { createAccessReview, formatTimestamp, getAccessReviews, getSession } from '@/lib/api';
import { accessReviewHref } from '@/lib/routes';
import { useAsyncAction, useRequest } from '@/lib/use-request';
import type { AccessReviewEntry } from '@/types';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  PRIMARY_BUTTON,
  Spinner,
  Table,
  Td,
  TextField,
  Th,
  TONES,
} from '@/components/ui';

const TEXTAREA =
  'mt-1 block w-full resize-y rounded-md border border-gray-300 bg-white px-2.5 py-1.5 text-sm text-gray-900 shadow-xs focus:border-indigo-500 focus:outline-hidden focus:ring-2 focus:ring-indigo-500/20';

const STATUS_TONES: Record<AccessReviewEntry['status'], string> = {
  draft: TONES.neutral,
  active: TONES.accent,
  completed: TONES.success,
};

function isPast(at: string | null): boolean {
  return Boolean(at && Date.parse(at) < Date.now());
}

function CreateForm({ onCreated }: { onCreated: (id: string) => void }) {
  const [name, setName] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [principals, setPrincipals] = useState('');
  const create = useAsyncAction(async () => {
    const created = await createAccessReview({
      name: name.trim(),
      status: 'draft',
      ...(dueDate ? { dueAt: new Date(`${dueDate}T00:00:00.000Z`).toISOString() } : {}),
      principals: principals
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean),
    });
    onCreated(created.id);
  });
  const principalCount = principals.split('\n').filter((line) => line.trim()).length;

  return (
    <Card
      title="Start an access review"
      description="List the IAM user and role ARNs this campaign covers (up to 200, one per line); reviewers decide per principal once the review is active."
    >
      <form
        className="space-y-4"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (name.trim() && principalCount > 0) void create.run();
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            label="Name"
            maxLength={200}
            placeholder="Q4 2026 admin access"
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
          <TextField
            label="Due date"
            type="date"
            value={dueDate}
            onChange={(event) => setDueDate(event.target.value)}
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700" htmlFor="review-principals">
            Covered principal ARNs (one per line)
          </label>
          <textarea
            id="review-principals"
            rows={5}
            className={TEXTAREA}
            placeholder={
              'arn:aws:iam::111122223333:role/Admin\narn:aws:iam::111122223333:user/deploy'
            }
            value={principals}
            onChange={(event) => setPrincipals(event.target.value)}
          />
          <div className="mt-0.5 text-right text-xs tabular-nums text-gray-500">
            {principalCount} / 200
          </div>
        </div>
        {create.error !== undefined && <ErrorState error={create.error} />}
        <button
          type="submit"
          className={PRIMARY_BUTTON}
          disabled={create.pending || !name.trim() || principalCount === 0 || principalCount > 200}
        >
          {create.pending && <Spinner />}
          {create.pending ? 'Creating…' : 'Create review'}
        </button>
      </form>
    </Card>
  );
}

export default function AccessReviewsPage() {
  const router = useRouter();
  const reviews = useRequest((signal) => getAccessReviews({ signal }), []);
  const session = useRequest((signal) => getSession({ signal }), []);

  const role = session.status === 'success' ? session.data.role : null;
  const canManage = role === 'Admin' || role === 'Analyst';
  const items = reviews.status === 'success' ? reviews.data.items : [];

  return (
    <>
      <PageHeader
        title="Access reviews"
        description="Campaigns over IAM users and roles: scope, per-principal reviewer decisions while active, and an evidence snapshot captured at completion."
      />
      <PageBody>
        {reviews.status === 'error' ? (
          <ErrorState error={reviews.error} onRetry={reviews.reload} />
        ) : reviews.status !== 'success' ? (
          <LoadingState label="Loading access reviews…" />
        ) : (
          <div className="space-y-6">
            {canManage && <CreateForm onCreated={(id) => router.push(accessReviewHref(id))} />}

            <Card title={`Reviews (${items.length})`} flush>
              {items.length === 0 ? (
                <EmptyState
                  title="No access reviews"
                  description="Create the first campaign above; reviewers work through it while it is active, and completing it captures the evidence snapshot."
                />
              ) : (
                <Table caption="Access review campaigns">
                  <thead>
                    <tr>
                      <Th>Review</Th>
                      <Th>Status</Th>
                      <Th>Due</Th>
                      <Th>Scope</Th>
                      <Th>Progress</Th>
                      <Th>Updated</Th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-200">
                    {items.map((review) => (
                      <tr key={review.id}>
                        <Td className="text-gray-900">
                          <Link href={accessReviewHref(review.id)} className={LINK}>
                            {review.name}
                          </Link>
                        </Td>
                        <Td>
                          <Badge tone={STATUS_TONES[review.status]}>{review.status}</Badge>
                        </Td>
                        <Td className={isPast(review.dueAt) ? 'text-red-700' : 'text-gray-500'}>
                          {review.dueAt ? formatTimestamp(review.dueAt) : '—'}
                          {isPast(review.dueAt) && review.status !== 'completed' && ' — passed'}
                        </Td>
                        <Td className="text-gray-500">{review.principals.length}</Td>
                        <Td className="text-gray-600">
                          {review.decided} of {review.principals.length} decided
                        </Td>
                        <Td className="text-gray-500">{formatTimestamp(review.updatedAt)}</Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              {reviews.data.truncated && (
                <p className="border-t border-gray-200 px-6 py-2 text-xs text-gray-500">
                  The list is bounded; more reviews exist than shown here.
                </p>
              )}
            </Card>
          </div>
        )}
      </PageBody>
    </>
  );
}
