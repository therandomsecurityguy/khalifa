'use client';

import Link from 'next/link';
import { Suspense, type ReactNode } from 'react';
import { useSearchParams } from 'next/navigation';
import { formatTimestamp, getAccounts, getDataAsset, isNotFound } from '@/lib/api';
import { useRequest } from '@/lib/use-request';
import {
  CATEGORY_LABELS,
  SCAN_ENGINE_LABELS,
  assetTypeLabel,
  dataFixSteps,
  dataTypeLabel,
} from '@/lib/data-security';
import { assetLocations } from '@/lib/match-locations';
import { resourceHref } from '@/lib/routes';
import { ReadersCard } from '@/components/readers-card';
import { WhereToLook } from '@/components/where-to-look';
import { ErrorState, LoadingState, NotFoundState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  StatusMessage,
  TONES,
  Table,
  Td,
  Th,
} from '@/components/ui';

const BACK = { backHref: '/data', backLabel: '← Back to Data security' };
// The API checks this too; checking here avoids a request for a bad link.
const DATA_ASSET_ARN =
  /^arn:aws(?:-[a-z]+)*:(?:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]|lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]{1,64})$/;
const ENGINE_LABEL = { macie: 'Macie', regex: 'Regex' } as const;

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-sm font-medium text-gray-500">{label}</dt>
      <dd className="mt-1 text-sm text-gray-900">{children}</dd>
    </div>
  );
}

function yesNo(value: boolean | null): string {
  return value === null ? 'Not collected' : value ? 'Yes' : 'No';
}

function DataAssetView({ arn }: { arn: string }) {
  const detail = useRequest((signal) => getDataAsset(arn, { signal }), [arn]);
  const accounts = useRequest((signal) => getAccounts({ signal }), []);

  if (detail.status === 'error') {
    if (isNotFound(detail.error)) {
      return (
        <NotFoundState
          title="Data asset"
          message="No sensitive data was found or tagged on that resource."
          {...BACK}
        />
      );
    }
    return (
      <>
        <PageHeader title="Data asset" {...BACK} />
        <PageBody>
          <ErrorState error={detail.error} onRetry={detail.reload} />
        </PageBody>
      </>
    );
  }
  if (detail.status !== 'success') {
    return (
      <>
        <PageHeader title="Data asset" {...BACK} />
        <PageBody>
          <LoadingState label="Loading data asset…" />
        </PageBody>
      </>
    );
  }

  const { asset, dataTypes, stale, tagGap, issues, issuesUnavailable, readers, locations } =
    detail.data;
  const { finding } = asset;
  const bucket = asset.type === 'S3Bucket';
  const accountName =
    (accounts.status === 'success' &&
      accounts.data.accounts.find((account) => account.id === asset.accountId)?.name) ||
    asset.accountId;
  const steps = dataFixSteps(detail.data);
  const found = assetLocations(asset.id, locations);

  return (
    <>
      <PageHeader title={asset.name} {...BACK} />
      <PageBody>
        <div className="mb-6 flex flex-wrap gap-2">
          <Badge tone={TONES.neutral}>{assetTypeLabel(asset.type)}</Badge>
          {asset.isPublic && <Badge tone={TONES.danger}>Public</Badge>}
          {bucket && asset.encrypted === false && <Badge tone={TONES.danger}>Not encrypted</Badge>}
          {tagGap === 'untagged' && <Badge tone={TONES.warning}>Not tagged</Badge>}
          {tagGap === 'under-classified' && <Badge tone={TONES.warning}>Tagged too low</Badge>}
          {stale && <Badge tone={TONES.warning}>Finding may be stale</Badge>}
        </div>
        {issuesUnavailable && (
          <StatusMessage tone="warning" className="mb-6">
            Open issues could not be loaded, so this list may be incomplete.
          </StatusMessage>
        )}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-6 lg:col-span-2">
            <Card
              title="What was found"
              description="Data types and counts only. Khalifa never stores or shows the data itself."
              flush
            >
              {dataTypes.length === 0 ? (
                <p className="px-6 py-5 text-sm text-gray-500">
                  The scanner found nothing here; it is listed because of its classification tag.
                </p>
              ) : (
                <Table caption="What was found">
                  <thead>
                    <tr>
                      <Th>Data type</Th>
                      <Th>Category</Th>
                      <Th>Sensitivity</Th>
                      <Th>Regulations</Th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-200 bg-white">
                    {dataTypes.map((type) => (
                      <tr key={type.type}>
                        <Td className="text-gray-900">{dataTypeLabel(type.type)}</Td>
                        <Td>
                          <Badge tone={TONES.neutral}>{CATEGORY_LABELS[type.category]}</Badge>
                        </Td>
                        <Td>
                          <Badge tone={TONES.severitySoft[type.sensitivity]}>
                            {type.sensitivity === 'high' ? 'High' : 'Medium'}
                          </Badge>
                        </Td>
                        <Td className="text-gray-600">{type.frameworks.join(', ') || '—'}</Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>

            <WhereToLook
              findings={found ? [found] : []}
              note="The daily scan checks again and updates this list."
            />

            <Card title="Details">
              <dl className="grid grid-cols-1 gap-x-6 gap-y-5 sm:grid-cols-2">
                <Fact label="Account">{accountName}</Fact>
                <Fact label="Env">{asset.env ?? 'Untagged'}</Fact>
                <Fact label="Public">{yesNo(asset.isPublic)}</Fact>
                {bucket && <Fact label="Default encryption">{yesNo(asset.encrypted)}</Fact>}
                <Fact label="Classification tag">{asset.tagClassification ?? 'Untagged'}</Fact>
                <Fact label="Classification found">{finding?.classification ?? 'None'}</Fact>
                {bucket && (
                  <Fact label="Scanned by">
                    {asset.scannedBy ? SCAN_ENGINE_LABELS[asset.scannedBy] : 'Not recorded yet'}
                  </Fact>
                )}
                <Fact label="Found by">
                  {finding?.engine ? ENGINE_LABEL[finding.engine] : 'Not scanned'}
                </Fact>
                <Fact label="Last scanned">
                  {finding?.scannedAt ? formatTimestamp(finding.scannedAt) : 'Never'}
                </Fact>
                {finding && (
                  <>
                    <Fact label="Confidence">{Math.round(finding.confidence * 100)}%</Fact>
                    <Fact label="Secrets found">{finding.secretCount}</Fact>
                    {bucket && (
                      <>
                        <Fact label="Objects sampled">{finding.sampleSize}</Fact>
                        <Fact label="KMS-encrypted objects skipped">{finding.skippedKms}</Fact>
                      </>
                    )}
                  </>
                )}
              </dl>
            </Card>

            {readers && (
              <ReadersCard
                readers={readers}
                noun={bucket ? 'bucket' : 'function'}
                description={
                  bucket
                    ? 'Roles, users and groups in this account whose identity policies allow s3:GetObject on every object in this bucket. Bucket policies, grants on part of the bucket, conditions, permission boundaries and SCPs are not evaluated.'
                    : "Roles, users and groups in this account whose identity policies allow reading this function's configuration, including its environment variables. Conditions, permission boundaries and SCPs are not evaluated."
                }
              />
            )}
          </div>

          <div className="space-y-6">
            <Card
              title="Open issues"
              description="Open data security issues that name this asset, by risk score."
              flush
            >
              {issues.length === 0 ? (
                <p className="px-6 py-5 text-sm text-gray-500">No open issues name this asset.</p>
              ) : (
                <ul className="max-h-80 divide-y divide-gray-200 overflow-y-auto">
                  {issues.map((issue) => (
                    <li key={issue.id} className="flex items-start gap-3 px-6 py-4">
                      <Badge tone={TONES.severitySoft[issue.severity]}>
                        {Math.round(issue.riskScore)}
                      </Badge>
                      <Link
                        href={`/issues/${encodeURIComponent(issue.id)}`}
                        className={`min-w-0 font-medium ${LINK}`}
                      >
                        {issue.title}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="What to do">
              {steps.length === 0 ? (
                <p className="text-sm text-gray-500">Nothing to fix from the collected data.</p>
              ) : (
                <ol className="list-decimal space-y-3 pl-5 text-sm text-gray-900">
                  {steps.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ol>
              )}
            </Card>
            <Card title="Explore">
              <ul className="space-y-2 text-sm">
                <li>
                  <Link href={resourceHref(asset.id)} className={LINK}>
                    Resource and its connections →
                  </Link>
                </li>
                <li>
                  <Link
                    href={`/attack-paths?from=any&to=resource&toResource=${encodeURIComponent(asset.id)}&hops=4`}
                    className={LINK}
                  >
                    Attack paths to this asset →
                  </Link>
                </li>
              </ul>
            </Card>
          </div>
        </div>
      </PageBody>
    </>
  );
}

function DataAsset() {
  const arn = useSearchParams().get('arn') ?? '';
  if (!DATA_ASSET_ARN.test(arn)) {
    return (
      <NotFoundState
        title="Data asset"
        message="That link does not name an S3 bucket or Lambda function."
        {...BACK}
      />
    );
  }
  return <DataAssetView arn={arn} />;
}

export default function DataAssetPage() {
  return (
    <Suspense fallback={<LoadingState label="Loading…" />}>
      <DataAsset />
    </Suspense>
  );
}
