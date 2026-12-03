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
        description="How roles are assigned in Khalifa, and the sign-in domain they apply to."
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
              <p className="text-sm text-gray-600">
                {roster.data.domain
                  ? `Anyone who signs in through Cloudflare Access with an @${roster.data.domain} email is a ${roster.data.defaultRole}.`
                  : `Any email the Access policy vouches for is a ${roster.data.defaultRole}.`}{' '}
                Analysts can also suppress and reopen issues; admins can also see this page and
                approve or deny response proposals. Membership lives in the Cognito user pool (
                <code>khalifa-admin</code>, <code>khalifa-analyst</code>,{' '}
                <code>khalifa-viewer</code>) and is managed with{' '}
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
