'use client';

import Link from 'next/link';
import { useEffect, useState, type ReactNode } from 'react';
import { formatTimestamp, getDataSecurity } from '@/lib/api';
import {
  CATEGORIES,
  CATEGORY_LABELS,
  SCAN_ENGINE_LABELS,
  SCAN_ERROR_LABELS,
  OTHER_TYPE,
  assetTypeLabel,
  assetsByType,
  matchesAsset,
  rankAssets,
  scanCoverage,
  type AssetFilters,
  type RankedAsset,
  type ScanCoverage,
} from '@/lib/data-security';
import { dataAssetHref, resourceHref } from '@/lib/routes';
import { SEVERITY_ORDER } from '@/lib/trends';
import { useRequest } from '@/lib/use-request';
import type {
  DataScanCoverage,
  DataScanCoverageGroup,
  DataSecurity,
  DataSecurityAsset,
  Severity,
} from '@/types';
import { ListDialog } from '@/components/list-dialog';
import { EmptyState, ErrorState, LoadingState, NoMatchesState } from '@/components/states';
import {
  Badge,
  Card,
  LINK,
  PageBody,
  PageHeader,
  SECONDARY_BUTTON,
  SelectField,
  StatusMessage,
  TONES,
  Table,
  Td,
  Th,
  TextField,
} from '@/components/ui';

const PAGE_SIZE = 30;
// Only buckets and functions have a scanner finding and a detail page.
const DETAIL_TYPES = new Set(['S3Bucket', 'LambdaFunction']);
const NO_FILTERS: AssetFilters = {
  query: '',
  type: '',
  category: '',
  exposure: '',
  scannedBy: '',
};
const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};
// Colorblind-checked categorical order, kept apart from the severity and scan
// engine colors; low-contrast hues are always labeled.
const SERIES_COLORS = ['#1baf7a', '#8a5cd6', '#e87ba4', '#2a78d6', '#eda100'];
const OTHER_COLOR = '#9ca3af';
// The donut ring's circumference is 100, so dash lengths are percentages.
const RING_RADIUS = 15.915;
const RING_GAP = 0.6;

function SeverityCard({ counts }: { counts: Record<Severity, number> }) {
  const total = SEVERITY_ORDER.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
  return (
    <Card title="Data security alerts" description="Open issues by severity">
      <div className="space-y-4">
        <p className="flex items-baseline gap-2">
          <span className="text-3xl font-semibold tabular-nums text-gray-900">{total}</span>
          <span className="text-gray-600">open {total === 1 ? 'alert' : 'alerts'}</span>
        </p>
        <div
          className="flex h-3 gap-0.5 overflow-hidden rounded-full bg-gray-100"
          aria-hidden="true"
        >
          {SEVERITY_ORDER.filter((severity) => counts[severity] > 0).map((severity) => (
            <span
              key={severity}
              className={TONES.severity[severity]}
              style={{ flexGrow: counts[severity] }}
            />
          ))}
        </div>
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {SEVERITY_ORDER.map((severity) => {
            const count = counts[severity] ?? 0;
            return (
              <div
                key={severity}
                className={`flex items-center gap-2 rounded-md border border-gray-200 px-3 py-2 text-sm ${count === 0 ? 'text-gray-400' : 'text-gray-700'}`}
              >
                <span
                  aria-hidden="true"
                  className={`h-2.5 w-2.5 rounded-full ${TONES.severity[severity]} ${count === 0 ? 'opacity-40' : ''}`}
                />
                <dt>{SEVERITY_LABEL[severity]}</dt>
                <dd
                  className={`ml-auto tabular-nums ${count === 0 ? '' : 'text-base font-semibold text-gray-900'}`}
                >
                  {count}
                </dd>
              </div>
            );
          })}
        </dl>
      </div>
    </Card>
  );
}

function Swatch({ color }: { color: string }) {
  return (
    <span
      aria-hidden="true"
      className="inline-block h-3 w-3 shrink-0 rounded-sm"
      style={{ backgroundColor: color }}
    />
  );
}

function AssetTypesCard({ assets }: { assets: DataSecurityAsset[] }) {
  const slices = assetsByType(assets).map((slice, index) => ({
    ...slice,
    label: slice.type === OTHER_TYPE ? 'Other' : assetTypeLabel(slice.type),
    color: slice.type === OTHER_TYPE ? OTHER_COLOR : SERIES_COLORS[index],
  }));
  const total = assets.length;
  const gap = slices.length > 1 ? RING_GAP : 0;
  let start = 0;
  const arcs = slices.map((slice) => {
    const share = (slice.count / total) * 100;
    const arc = { ...slice, start, length: Math.max(share - gap, 0) };
    start += share;
    return arc;
  });
  return (
    <Card title="Services with sensitive data" description="By service">
      {total === 0 ? (
        <EmptyState title="No services with sensitive data yet" />
      ) : (
        <div className="flex flex-wrap items-center justify-center gap-8">
          <div className="relative h-32 w-32 shrink-0">
            <svg
              viewBox="0 0 36 36"
              className="h-full w-full -rotate-90"
              role="img"
              aria-label={`${total} services with sensitive data`}
            >
              {arcs.map((arc) => (
                <circle
                  key={arc.type}
                  cx="18"
                  cy="18"
                  r={RING_RADIUS}
                  fill="none"
                  stroke={arc.color}
                  strokeWidth="5"
                  strokeDasharray={`${arc.length} ${100 - arc.length}`}
                  strokeDashoffset={-arc.start}
                >
                  <title>{`${arc.label}: ${arc.count}`}</title>
                </circle>
              ))}
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-semibold tabular-nums text-gray-900">{total}</span>
              <span className="text-xs text-gray-500">services</span>
            </div>
          </div>
          <ul className="min-w-0 flex-1 space-y-2 text-sm">
            {slices.map((slice) => (
              <li key={slice.type} className="flex items-center gap-2">
                <Swatch color={slice.color} />
                <span className="flex-1 truncate text-gray-600">{slice.label}</span>
                <span className="tabular-nums text-gray-900">{slice.count}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

// Scan engine colors, kept apart from the service and severity colors.
const COVERAGE_COLORS = {
  macie: '#2a78d6',
  regex: '#eb6834',
  none: '#cbd2dc',
  failed: '#c62828',
} as const;
const COVERAGE_LABELS = {
  macie: 'Macie',
  regex: 'Regex',
  none: 'Not scanned',
  failed: 'Failed',
} as const;

function CoverageList({
  title,
  description,
  group,
}: {
  title: string;
  description: string;
  group: DataScanCoverageGroup;
}) {
  const failed = group.items.some((item) => item.errorType);
  return (
    <ListDialog
      title={title}
      description={description}
      detailLabel={failed ? 'Reason' : 'Account'}
      total={group.count}
      rows={group.items.map((item) => ({
        id: item.id,
        name: item.name,
        href: resourceHref(item.id),
        detail: item.errorType ? SCAN_ERROR_LABELS[item.errorType] : item.accountId,
      }))}
    />
  );
}

function CoverageRow({
  label,
  count,
  tone = '',
  children,
}: {
  label: string;
  count: number;
  tone?: string;
  children?: ReactNode;
}) {
  return (
    <div className="space-y-1">
      <div className="flex justify-between gap-4 text-sm">
        <dt className="text-gray-600">{label}</dt>
        <dd className={`font-semibold tabular-nums ${tone || 'text-gray-900'}`}>{count}</dd>
      </div>
      {children}
    </div>
  );
}

function EnginePanel({
  engine,
  scanned,
  failed,
  findings,
  children,
}: {
  engine: 'macie' | 'regex';
  scanned: DataScanCoverageGroup;
  failed: DataScanCoverageGroup;
  findings: number;
  children?: ReactNode;
}) {
  const name = COVERAGE_LABELS[engine];
  return (
    <section className="rounded-md border border-gray-200 p-4">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-medium text-gray-900">
        <Swatch color={COVERAGE_COLORS[engine]} />
        {name}
      </h3>
      <dl className="space-y-3">
        <CoverageRow label="Buckets scanned" count={scanned.count}>
          <CoverageList
            title={`Scanned by ${name}`}
            description={`${scanned.count} buckets`}
            group={scanned}
          />
        </CoverageRow>
        <CoverageRow
          label="Failed"
          count={failed.count}
          tone={failed.count > 0 ? 'text-red-700' : 'text-green-700'}
        >
          <CoverageList
            title={`Failed in ${name}`}
            description={`${failed.count} failed on the latest scan`}
            group={failed}
          />
        </CoverageRow>
        {children}
        <CoverageRow label="Findings" count={findings} />
      </dl>
    </section>
  );
}

function CoverageCard({
  coverage,
  buckets,
}: {
  coverage: ScanCoverage;
  buckets: DataScanCoverage;
}) {
  const lastScan = buckets.checkedAt ?? coverage.lastScan;
  const engines = (Object.keys(COVERAGE_LABELS) as Array<keyof typeof COVERAGE_LABELS>).map(
    (engine) => ({ engine, count: buckets.counts[engine] })
  );
  return (
    <Card
      title="Scan coverage"
      description={[
        lastScan ? `Last scan ${formatTimestamp(lastScan)}` : 'Not scanned yet',
        `${coverage.objectsSampled} objects sampled`,
        `${coverage.skippedKms} KMS-encrypted skipped`,
      ].join(' · ')}
    >
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.15fr_1fr_1fr]">
        <div className="space-y-3">
          <p className="flex items-baseline gap-2">
            <span className="text-3xl font-semibold tabular-nums text-gray-900">
              {buckets.total}
            </span>
            <span className="text-gray-600">buckets on the latest scan</span>
          </p>
          {buckets.total > 0 && (
            <div className="flex h-2.5 gap-0.5 overflow-hidden rounded-full" aria-hidden="true">
              {engines
                .filter(({ count }) => count > 0)
                .map(({ engine, count }) => (
                  <span
                    key={engine}
                    style={{ flexGrow: count, backgroundColor: COVERAGE_COLORS[engine] }}
                  />
                ))}
            </div>
          )}
          <dl className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-sm">
            {engines.map(({ engine, count }) => (
              <div key={engine} className="flex items-center gap-2">
                <Swatch color={COVERAGE_COLORS[engine]} />
                <dt className="flex-1 text-gray-600">{COVERAGE_LABELS[engine]}</dt>
                <dd className="font-semibold tabular-nums text-gray-900">{count}</dd>
              </div>
            ))}
          </dl>
          <CoverageList
            title="Not scanned"
            description={`${buckets.notScanned.count} buckets neither Macie nor regex checks`}
            group={buckets.notScanned}
          />
        </div>
        <EnginePanel
          engine="macie"
          scanned={buckets.macie.scanned}
          failed={buckets.macie.failed}
          findings={coverage.macie}
        />
        <EnginePanel
          engine="regex"
          scanned={buckets.regex.scanned}
          failed={buckets.regex.failed}
          findings={coverage.regex}
        >
          <CoverageRow label="Lambdas scanned" count={buckets.regex.functions.count}>
            <CoverageList
              title="Lambdas scanned by regex"
              description={`${buckets.regex.functions.count} functions`}
              group={buckets.regex.functions}
            />
          </CoverageRow>
        </EnginePanel>
      </div>
      {buckets.truncated && (
        <p className="mt-3 text-xs text-gray-500">
          Some buckets on the latest scan are not counted.
        </p>
      )}
    </Card>
  );
}

function yesNo(value: boolean | null): string {
  return value === null ? '—' : value ? 'Yes' : 'No';
}

function AssetRow({ asset }: { asset: RankedAsset }) {
  const classification = asset.finding?.classification ?? asset.tagClassification;
  return (
    <tr>
      <Td className="max-w-xs">
        <Link
          href={DETAIL_TYPES.has(asset.type) ? dataAssetHref(asset.id) : resourceHref(asset.id)}
          className={`${LINK} block truncate`}
          title={asset.id}
        >
          {asset.name || asset.id}
        </Link>
        <div className="text-xs text-gray-500">{assetTypeLabel(asset.type)}</div>
      </Td>
      <Td className="tabular-nums">{asset.accountId}</Td>
      <Td>
        <div className="flex flex-wrap gap-1">
          {CATEGORIES.filter((category) => asset.counts[category] > 0).map((category) => (
            <Badge key={category} tone={TONES.neutral}>
              {`${CATEGORY_LABELS[category]} ${asset.counts[category]}`}
            </Badge>
          ))}
          {asset.total === 0 && <span className="text-gray-500">Tagged only</span>}
        </div>
      </Td>
      <Td>{asset.isPublic ? <Badge tone={TONES.danger}>Public</Badge> : yesNo(asset.isPublic)}</Td>
      <Td>{yesNo(asset.encrypted)}</Td>
      <Td className="capitalize">{classification ?? '—'}</Td>
      <Td>{asset.scannedBy ? SCAN_ENGINE_LABELS[asset.scannedBy] : '—'}</Td>
      <Td className="whitespace-nowrap">
        {asset.finding?.scannedAt ? formatTimestamp(asset.finding.scannedAt) : '—'}
      </Td>
    </tr>
  );
}

function FindingsCard({ ranked }: { ranked: RankedAsset[] }) {
  const [filters, setFilters] = useState<AssetFilters>(NO_FILTERS);
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [filters]);
  const matches = ranked.filter((asset) => matchesAsset(asset, filters));
  const pages = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const first = (current - 1) * PAGE_SIZE;
  const last = Math.min(first + PAGE_SIZE, matches.length);
  const types = [...new Set(ranked.map((asset) => asset.type))].sort();
  const activeFilters = [
    filters.query.trim() && `Search "${filters.query.trim()}"`,
    filters.type && `Service ${assetTypeLabel(filters.type)}`,
    filters.category && `Data ${CATEGORY_LABELS[filters.category]}`,
    filters.exposure && (filters.exposure === 'public' ? 'Public' : 'Not public'),
    filters.scannedBy && `Scanned by ${SCAN_ENGINE_LABELS[filters.scannedBy]}`,
  ].filter((label): label is string => Boolean(label));
  function update(change: Partial<AssetFilters>): void {
    setFilters((previous) => ({ ...previous, ...change }));
  }

  return (
    <Card title="Data findings" description="Services with sensitive data found or tagged" flush>
      <div className="grid grid-cols-1 gap-4 border-b border-gray-200 p-4 md:grid-cols-5">
        <TextField
          label="Search"
          type="search"
          placeholder="Name, ARN or account"
          value={filters.query}
          maxLength={200}
          onChange={(event) => update({ query: event.target.value })}
        />
        <SelectField
          label="Service"
          value={filters.type}
          onChange={(event) => update({ type: event.target.value })}
        >
          <option value="">All services</option>
          {types.map((type) => (
            <option key={type} value={type}>
              {assetTypeLabel(type)}
            </option>
          ))}
        </SelectField>
        <SelectField
          label="Data category"
          value={filters.category}
          onChange={(event) => update({ category: event.target.value as AssetFilters['category'] })}
        >
          <option value="">All categories</option>
          {CATEGORIES.map((category) => (
            <option key={category} value={category}>
              {CATEGORY_LABELS[category]}
            </option>
          ))}
        </SelectField>
        <SelectField
          label="Public"
          value={filters.exposure}
          onChange={(event) => update({ exposure: event.target.value as AssetFilters['exposure'] })}
        >
          <option value="">Any</option>
          <option value="public">Public</option>
          <option value="private">Not public</option>
        </SelectField>
        <SelectField
          label="Scanned by"
          value={filters.scannedBy}
          onChange={(event) =>
            update({ scannedBy: event.target.value as AssetFilters['scannedBy'] })
          }
        >
          <option value="">Any</option>
          {(Object.keys(SCAN_ENGINE_LABELS) as Array<keyof typeof SCAN_ENGINE_LABELS>).map(
            (engine) => (
              <option key={engine} value={engine}>
                {SCAN_ENGINE_LABELS[engine]}
              </option>
            )
          )}
        </SelectField>
      </div>
      {ranked.length === 0 ? (
        <EmptyState title="No services with sensitive data yet" />
      ) : matches.length === 0 ? (
        <NoMatchesState
          noun="services"
          activeFilters={activeFilters}
          onClear={() => setFilters(NO_FILTERS)}
        />
      ) : (
        <>
          <Table caption="Data findings" className="min-w-[56rem]">
            <thead>
              <tr>
                <Th>Service</Th>
                <Th>Account</Th>
                <Th>Sensitive data</Th>
                <Th>Public</Th>
                <Th>Encrypted</Th>
                <Th>Classification</Th>
                <Th>Scanned by</Th>
                <Th>Last scanned</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 bg-white">
              {matches.slice(first, last).map((asset) => (
                <AssetRow key={asset.id} asset={asset} />
              ))}
            </tbody>
          </Table>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-gray-200 px-6 py-3 text-sm text-gray-600">
            <span className="tabular-nums">
              Showing {pages > 1 ? `${first + 1}–${last}` : matches.length} of {matches.length}{' '}
              {matches.length === 1 ? 'service' : 'services'}
            </span>
            {pages > 1 && (
              <nav aria-label="Pages" className="flex items-center gap-3">
                <button
                  type="button"
                  className={SECONDARY_BUTTON}
                  disabled={current === 1}
                  onClick={() => setPage(current - 1)}
                >
                  Previous
                </button>
                <span className="tabular-nums" aria-live="polite">
                  Page {current} of {pages}
                </span>
                <button
                  type="button"
                  className={SECONDARY_BUTTON}
                  disabled={current === pages}
                  onClick={() => setPage(current + 1)}
                >
                  Next
                </button>
              </nav>
            )}
          </div>
        </>
      )}
    </Card>
  );
}

function Dashboard({ data }: { data: DataSecurity }) {
  const ranked = rankAssets(data.assets, data.dataTypes);
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <SeverityCard counts={data.alerts.bySeverity} />
        <AssetTypesCard assets={data.assets} />
      </div>
      <CoverageCard coverage={scanCoverage(data.assets)} buckets={data.coverage} />
      <FindingsCard ranked={ranked} />
    </div>
  );
}

export default function DataSecurityPage() {
  const data = useRequest((signal) => getDataSecurity({ signal }), []);

  let body;
  if (data.status === 'error') {
    body = <ErrorState error={data.error} onRetry={data.reload} />;
  } else if (data.status !== 'success') {
    body = <LoadingState label="Loading data security…" />;
  } else {
    body = <Dashboard data={data.data} />;
  }

  return (
    <>
      <PageHeader
        title="Data security"
        description="Where sensitive data was found or is tagged, and the open issues that involve it. Khalifa records data types and counts only, never the data itself."
      />
      <PageBody>
        {data.status === 'success' && data.data.truncated && (
          <StatusMessage tone="warning" className="mb-4">
            More assets exist than this page loads; some are not counted.
          </StatusMessage>
        )}
        {data.status === 'success' && data.data.issuesUnavailable && (
          <StatusMessage tone="warning" className="mb-4">
            Open issues could not be loaded, so alert counts may be incomplete.
          </StatusMessage>
        )}
        {body}
      </PageBody>
    </>
  );
}
