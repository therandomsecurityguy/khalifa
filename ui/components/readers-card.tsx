'use client';

import Link from 'next/link';
import { useState } from 'react';
import { resourceHref } from '@/lib/routes';
import { POLICY_KIND, SCOPE_LABEL, TYPE_LABEL } from '@/lib/secret-grants';
import type { SecretReader } from '@/types';
import { Badge, Card, LINK, StatusMessage, TONES, Table, Td, Th } from '@/components/ui';

type Readers = { items: SecretReader[]; truncated: boolean; unavailable: boolean };

// Broad: reaches the resource without naming it.
function isBroad(reader: SecretReader): boolean {
  return reader.grants.some(
    (grant) => grant.scope === 'all' || grant.scope === 'not-resource' || grant.notAction
  );
}

export function ReadersCard({
  readers,
  description,
  noun,
}: {
  readers: Readers;
  description: string;
  // What a grant naming this resource is labelled with: "This secret".
  noun: string;
}) {
  const [broadOnly, setBroadOnly] = useState(false);
  const shown = broadOnly ? readers.items.filter(isBroad) : readers.items;
  const broad = readers.items.filter(isBroad).length;
  return (
    <Card
      title="Who can read it"
      description={description}
      actions={
        readers.items.length > 0 ? (
          <div role="group" aria-label="Show" className="inline-flex rounded-md bg-gray-100 p-0.5">
            {[
              { label: `All (${readers.items.length})`, value: false },
              { label: `Broad only (${broad})`, value: true },
            ].map((option) => (
              <button
                key={option.label}
                type="button"
                aria-pressed={broadOnly === option.value}
                onClick={() => setBroadOnly(option.value)}
                className="rounded px-3 py-1 text-sm font-medium text-gray-600 aria-pressed:bg-white aria-pressed:text-gray-900 aria-pressed:shadow-sm"
              >
                {option.label}
              </button>
            ))}
          </div>
        ) : undefined
      }
      flush
    >
      {readers.unavailable ? (
        <StatusMessage tone="warning" className="m-4">
          Readers could not be worked out right now. Try reloading the page.
        </StatusMessage>
      ) : readers.items.length === 0 ? (
        <p className="px-6 py-5 text-sm text-gray-500">
          No role, user or group in this account has an identity policy that allows reading it.
        </p>
      ) : (
        <>
          <Table caption="Who can read it" scrollClassName="max-h-[28rem] overflow-y-auto">
            <thead>
              <tr>
                <Th className="sticky top-0">Principal</Th>
                <Th className="sticky top-0">Granted by</Th>
                <Th className="sticky top-0">Scope</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 bg-white">
              {shown.map((reader) => {
                const grant = reader.grants[0];
                return (
                  <tr key={reader.id}>
                    <Td className="align-top">
                      <Link
                        href={resourceHref(reader.id)}
                        className={`[overflow-wrap:anywhere] ${LINK}`}
                      >
                        {reader.name}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-gray-500">
                        {TYPE_LABEL[reader.type]}
                        {reader.admin && <Badge tone={TONES.danger}>Admin</Badge>}
                        {reader.mayBeDenied && <Badge tone={TONES.warning}>May be denied</Badge>}
                      </div>
                    </Td>
                    <Td className="align-top">
                      <div className="[overflow-wrap:anywhere]">{grant.policyName}</div>
                      <div className="text-xs text-gray-500">
                        {POLICY_KIND[grant.policyKind]} policy
                        {reader.grants.length > 1 && ` · +${reader.grants.length - 1} more`}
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
                          {grant.scope === 'secret' ? `This ${noun}` : SCOPE_LABEL[grant.scope]}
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
          {readers.truncated && (
            <p className="border-t border-gray-200 px-6 py-3 text-sm text-gray-500">
              Showing the first {readers.items.length} readers; more exist.
            </p>
          )}
        </>
      )}
    </Card>
  );
}
