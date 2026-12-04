'use client';

import { ApiError, getAccess } from '@/lib/api';
import { useRequest } from '@/lib/use-request';
import { EmptyState, ErrorState, LoadingState } from '@/components/states';
import { Card, PageBody, PageHeader, Table, Td, Th } from '@/components/ui';

export default function AccessPage() {
  const roster = useRequest((signal) => getAccess({ signal }), []);

  return (
    <>
      <PageHeader
        title="Access"
        description="Who holds a role in Khalifa, how roles are assigned, and the sign-in domain they apply to."
      />
      <PageBody>
        <div aria-busy={roster.status === 'loading'} className="space-y-4">
          {roster.status === 'error' ? (
            roster.error instanceof ApiError && roster.error.status === 403 ? (
              <Card flush>
                <EmptyState
                  title="This page is for admins."
                  description="Your role does not include it. Ask a Khalifa admin if you need it."
                />
              </Card>
            ) : (
              <ErrorState error={roster.error} onRetry={roster.reload} />
            )
          ) : roster.status !== 'success' ? (
            <LoadingState label="Loading roles…" />
          ) : (
            <>
              {roster.data.membersUnavailable ? (
                <Card flush>
                  <Table caption="Cognito groups and the role each grants">
                    <thead>
                      <tr>
                        <Th>Group</Th>
                        <Th>Role</Th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200">
                      {roster.data.assignments.map((entry) => (
                        <tr key={entry.group}>
                          <Td className="font-medium text-gray-900">{entry.group}</Td>
                          <Td>{entry.role}</Td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                </Card>
              ) : (
                <Card flush>
                  {roster.data.assignments.every((entry) => entry.members.length === 0) ? (
                    <EmptyState title="No one holds a role yet." />
                  ) : (
                    <>
                      <Table caption="People with a role">
                        <thead>
                          <tr>
                            <Th>Email</Th>
                            <Th>Role</Th>
                            <Th>Group</Th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-200">
                          {roster.data.assignments.flatMap((entry) =>
                            entry.members.map((member) => (
                              <tr key={`${entry.group}/${member.username}`}>
                                <Td className="font-medium text-gray-900">
                                  <span className="[overflow-wrap:anywhere]">
                                    {member.email ?? member.username}
                                  </span>
                                  {(!member.enabled || member.status !== 'CONFIRMED') && (
                                    <span className="ml-2 text-xs text-gray-500">
                                      {member.enabled ? member.status.toLowerCase() : 'disabled'}
                                    </span>
                                  )}
                                </Td>
                                <Td>{entry.role}</Td>
                                <Td className="text-gray-500">{entry.group}</Td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </Table>
                      {roster.data.assignments.some((entry) => entry.membersTruncated) && (
                        <p className="border-t border-gray-200 px-6 py-3 text-sm text-gray-500">
                          At least one group has more members than shown.
                        </p>
                      )}
                    </>
                  )}
                </Card>
              )}
              <p className="text-sm text-gray-600">
                {roster.data.domain
                  ? `Anyone who signs in through Cloudflare Access with an @${roster.data.domain} email is a ${roster.data.defaultRole}.`
                  : `Any email the Access policy vouches for is a ${roster.data.defaultRole}.`}{' '}
                Analysts can also suppress and reopen issues; admins can also see this page and
                approve or deny response proposals.{' '}
                {roster.data.membersUnavailable
                  ? 'Cognito is not configured or its directory could not be read, so members are not listed. '
                  : ''}
                Membership lives in the Cognito user pool groups (<code>khalifa-admin</code>,{' '}
                <code>khalifa-analyst</code>, <code>khalifa-viewer</code>) and is managed with{' '}
                <code>aws cognito-idp admin-add-user-to-group</code>. Roles given to API service
                tokens are not listed.
              </p>
            </>
          )}
        </div>
      </PageBody>
    </>
  );
}
