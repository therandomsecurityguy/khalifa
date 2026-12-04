'use client';

import Link from 'next/link';
import { getReadableSecrets } from '@/lib/api';
import { useRequest } from '@/lib/use-request';
import { resourceHref, secretHref } from '@/lib/routes';
import { POLICY_KIND, SCOPE_LABEL } from '@/lib/secret-grants';
import type { ReadableSecrets } from '@/types';
import { ErrorState, LoadingState } from '@/components/states';
import { Badge, Card, LINK, TONES, Table, Td, Th } from '@/components/ui';

export const READABLE_SECRET_SUBJECTS = [
  'IamRole',
  'IamUser',
  'IamGroup',
  'LambdaFunction',
  'Ec2Instance',
];

const WORKLOADS = ['LambdaFunction', 'Ec2Instance'];

function description(label: string, through: ReadableSecrets['through']): string {
  const limits =
    'Conditions, permission boundaries, SCPs, key policies and resource policies are not evaluated.';
  if (WORKLOADS.includes(label)) {
    const extra =
      label === 'Ec2Instance' ? ' Pods on an EKS node may also have roles of their own.' : '';
    return `Secrets Manager secrets in this account that its role's identity policies allow it to read. ${limits}${extra}`;
  }
  const groups = through.length > 0 ? ", together with its groups' policies" : '';
  return `Secrets Manager secrets in this account that its identity policies allow it to read${groups}. ${limits}`;
}

export function ReadableSecretsCard({ arn, label }: { arn: string; label: string }) {
  const readable = useRequest((signal) => getReadableSecrets(arn, { signal }), [arn]);
  if (readable.status === 'error') {
    return <ErrorState error={readable.error} onRetry={readable.reload} />;
  }
  if (readable.status !== 'success') return <LoadingState label="Loading readable secrets…" />;
  const { items, through, truncated } = readable.data;
  const roleMissing = WORKLOADS.includes(label) && through.length === 0;
  return (
    <Card title="Secrets it can read" description={description(label, through)} flush>
      {roleMissing ? (
        <p className="px-6 py-5 text-sm text-gray-500">
          No IAM role for it is in the graph, so its secrets can&apos;t be worked out.
        </p>
      ) : items.length === 0 ? (
        <p className="px-6 py-5 text-sm text-gray-500">
          No identity policy allows it to read any secret in this account.
        </p>
      ) : (
        <>
          <Table caption="Secrets it can read">
            <thead>
              <tr>
                <Th>Secret</Th>
                <Th>Granted by</Th>
                <Th>Scope</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 bg-white">
              {items.map((secret) => {
                const grant = secret.grants[0];
                return (
                  <tr key={secret.id}>
                    <Td className="align-top">
                      <Link
                        href={secretHref(secret.id)}
                        className={`[overflow-wrap:anywhere] ${LINK}`}
                      >
                        {secret.name}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-gray-500">
                        {secret.region}
                        {secret.mayBeDenied && <Badge tone={TONES.warning}>May be denied</Badge>}
                      </div>
                    </Td>
                    <Td className="align-top">
                      <div className="[overflow-wrap:anywhere]">{grant.policyName}</div>
                      <div className="text-xs text-gray-500">
                        {POLICY_KIND[grant.policyKind]} policy
                        {grant.via && (
                          <>
                            {' · via '}
                            {grant.via.type}{' '}
                            <Link href={resourceHref(grant.via.id)} className={LINK}>
                              {grant.via.name}
                            </Link>
                          </>
                        )}
                        {secret.grants.length > 1 && ` · +${secret.grants.length - 1} more`}
                      </div>
                    </Td>
                    <Td className="align-top">
                      <div className="flex flex-wrap gap-1.5">
                        <Badge
                          tone={
                            grant.scope === 'secret' || grant.scope === 'pattern'
                              ? TONES.neutral
                              : TONES.warning
                          }
                        >
                          {SCOPE_LABEL[grant.scope]}
                        </Badge>
                        {grant.notAction && (
                          <Badge tone={TONES.warning}>All actions but listed</Badge>
                        )}
                        {grant.conditional && <Badge tone={TONES.info}>Conditional</Badge>}
                      </div>
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
          {truncated && (
            <p className="border-t border-gray-200 px-6 py-3 text-sm text-gray-500">
              Showing the first {items.length} secrets; the lookup was cut short, so more may exist.
            </p>
          )}
        </>
      )}
    </Card>
  );
}
