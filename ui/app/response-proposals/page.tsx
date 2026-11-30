'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import {
  createResponseProposal,
  formatTimestamp,
  getResponseProposals,
  getSession,
} from '@/lib/api';
import { RESPONSE_ACTION_LABELS, PROPOSAL_STATUS_TONES, RESPONSE_ACTIONS } from '@/lib/proposals';
import { responseProposalHref } from '@/lib/routes';
import { useAsyncAction, useRequest } from '@/lib/use-request';
import type { ResponseAction, ResponseProposal } from '@/types';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  PRIMARY_BUTTON,
  SelectField,
  Spinner,
  Table,
  Td,
  TextField,
  Th,
} from '@/components/ui';

const TEXTAREA =
  'mt-1 block w-full resize-y rounded-md border border-gray-300 bg-white px-2.5 py-1.5 text-sm text-gray-900 shadow-xs focus:border-indigo-500 focus:outline-hidden focus:ring-2 focus:ring-indigo-500/20';

const NO_EXECUTOR_NOTE =
  'No executor exists: a proposal records intent only, nothing touches AWS, and every proposal expires whether or not it was approved.';

function expiresPast(proposal: ResponseProposal): boolean {
  return (
    (proposal.status === 'proposed' || proposal.status === 'approved') &&
    Number.isFinite(Date.parse(proposal.expiresAt)) &&
    Date.parse(proposal.expiresAt) < Date.now()
  );
}

function CreateForm({ onCreated }: { onCreated: (id: string) => void }) {
  const [action, setAction] = useState<ResponseAction>('notify-owners');
  const [accountId, setAccountId] = useState('');
  const [resourceArn, setResourceArn] = useState('');
  const [reason, setReason] = useState('');
  const [ruleId, setRuleId] = useState('');
  const [expiresOn, setExpiresOn] = useState('');
  const create = useAsyncAction(async () => {
    const created = await createResponseProposal({
      action,
      target: { accountId: accountId.trim(), resourceArn: resourceArn.trim() },
      reason: reason.trim(),
      ...(ruleId.trim() ? { ruleId: ruleId.trim() } : {}),
      ...(expiresOn ? { expiresAt: new Date(`${expiresOn}T00:00:00.000Z`).toISOString() } : {}),
    });
    onCreated(created.id);
  });

  return (
    <Card title="Propose a remediation" description={NO_EXECUTOR_NOTE}>
      <form
        className="space-y-4"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (action && accountId.trim() && resourceArn.trim() && reason.trim()) void create.run();
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <SelectField
            label="Action"
            value={action}
            onChange={(event) => setAction(event.target.value as ResponseAction)}
          >
            {RESPONSE_ACTIONS.map((id) => (
              <option key={id} value={id}>
                {RESPONSE_ACTION_LABELS[id]}
              </option>
            ))}
          </SelectField>
          <TextField
            label="Target account id"
            placeholder="111122223333"
            maxLength={12}
            value={accountId}
            onChange={(event) => setAccountId(event.target.value)}
          />
        </div>
        <TextField
          label="Target resource ARN"
          placeholder="arn:aws:iam::111122223333:access-key/AKIAEXAMPLE"
          maxLength={512}
          value={resourceArn}
          onChange={(event) => setResourceArn(event.target.value)}
        />
        <div>
          <label className="block text-sm font-medium text-gray-700" htmlFor="proposal-reason">
            Reason
          </label>
          <textarea
            id="proposal-reason"
            rows={3}
            maxLength={1000}
            className={TEXTAREA}
            placeholder="Exposed key committed to a public repository; the owner confirmed it is superseded."
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            label="Originating rule (optional)"
            placeholder="RULE-018"
            maxLength={8}
            value={ruleId}
            onChange={(event) => setRuleId(event.target.value)}
          />
          <TextField
            label="Expires (optional)"
            type="date"
            hint="Defaults to 72 hours; at most 30 days. Expiry is mandatory."
            value={expiresOn}
            onChange={(event) => setExpiresOn(event.target.value)}
          />
        </div>
        {create.error !== undefined && <ErrorState error={create.error} />}
        <button
          type="submit"
          className={PRIMARY_BUTTON}
          disabled={create.pending || !accountId.trim() || !resourceArn.trim() || !reason.trim()}
        >
          {create.pending && <Spinner />}
          {create.pending ? 'Recording…' : 'Record proposal'}
        </button>
      </form>
    </Card>
  );
}

export default function ResponseProposalsPage() {
  const router = useRouter();
  const proposals = useRequest((signal) => getResponseProposals({ signal }), []);
  const session = useRequest((signal) => getSession({ signal }), []);

  const role = session.status === 'success' ? session.data.role : null;
  const canPropose = role === 'Admin' || role === 'Analyst';
  const items = proposals.status === 'success' ? proposals.data.items : [];

  return (
    <>
      <PageHeader
        title="Response proposals"
        description="Candidate remediations recorded for human decision: Analyst+ proposes against an exact target, an Admin approves or denies exactly once, and every proposal expires."
      />
      <PageBody>
        {proposals.status === 'error' ? (
          <ErrorState error={proposals.error} onRetry={proposals.reload} />
        ) : proposals.status !== 'success' ? (
          <LoadingState label="Loading response proposals…" />
        ) : (
          <div className="space-y-6">
            {canPropose && <CreateForm onCreated={(id) => router.push(responseProposalHref(id))} />}

            <Card title={`Proposals (${items.length})`} flush>
              {items.length === 0 ? (
                <EmptyState
                  title="No response proposals"
                  description="Record the first candidate remediation above. Approvals are single-use and record intent only — nothing executes yet."
                />
              ) : (
                <Table caption="Response proposals">
                  <thead>
                    <tr>
                      <Th>Action</Th>
                      <Th>Status</Th>
                      <Th>Target</Th>
                      <Th>Expires</Th>
                      <Th>Requested</Th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-200">
                    {items.map((proposal) => (
                      <tr key={proposal.id}>
                        <Td className="text-gray-900">
                          <Link href={responseProposalHref(proposal.id)} className={LINK}>
                            {RESPONSE_ACTION_LABELS[proposal.action]}
                          </Link>
                        </Td>
                        <Td>
                          <Badge tone={PROPOSAL_STATUS_TONES[proposal.status]}>
                            {proposal.status}
                          </Badge>
                        </Td>
                        <Td className="max-w-md truncate font-mono text-xs text-gray-600">
                          <span title={proposal.target.resourceArn}>
                            {proposal.target.resourceArn}
                          </span>
                        </Td>
                        <Td className={expiresPast(proposal) ? 'text-red-700' : 'text-gray-500'}>
                          {formatTimestamp(proposal.expiresAt)}
                          {expiresPast(proposal) && ' — passed'}
                        </Td>
                        <Td className="text-gray-500">
                          {formatTimestamp(proposal.requestedAt)} by {proposal.requestedBy}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              {proposals.data.truncated && (
                <p className="border-t border-gray-200 px-6 py-2 text-xs text-gray-500">
                  The list is bounded; more proposals exist than shown here.
                </p>
              )}
            </Card>
          </div>
        )}
      </PageBody>
    </>
  );
}
