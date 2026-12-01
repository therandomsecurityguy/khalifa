import {
  CloudFrontClient,
  GetDistributionConfigCommand,
  ListDistributionsCommand,
  type DistributionConfig,
  type DistributionSummary,
} from '@aws-sdk/client-cloudfront';
import { mapBounded } from '../../shared/concurrency';
import { collectPaginated } from '../../shared/pagination';
import type { GraphEdge, GraphNode } from '../../shared/types';

// CloudFront distributions: the account's public HTTPS edge. Collected
// read-only (ListDistributions + GetDistributionConfig per distribution),
// once per account on the global pass, like S3 and IAM.
//
// `is_internet_facing` is set from the distribution's own Enabled flag: an
// enabled distribution serves its cloudfront.net domain to anyone, which is
// what the exposure stage turns into `is_internet_exposed`. Origin
// relationships stay **properties** (`origin_domains`,
// `origin_access_control_ids`, legacy OAI ids) on purpose: an S3 origin
// behind OAC/OAI leaves the bucket private, so an edge that let attack-path
// queries traverse distribution→bucket would claim exposure the bucket does
// not have. A reviewed rule (or an OAC-aware edge) can consume the properties
// later.
export interface CloudFrontResult {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const MAX_ALIASES = 100;
const MAX_ORIGINS = 100;

function isNoSuchDistribution(error: unknown): boolean {
  return error instanceof Error && error.name === 'NoSuchDistribution';
}

function strings(values: Array<string | undefined> | undefined): string[] {
  return [...new Set((values ?? []).filter((value): value is string => Boolean(value)))];
}

export function cloudFrontDistributionNode(
  accountId: string,
  summary: DistributionSummary,
  config: DistributionConfig | undefined
): GraphNode | undefined {
  if (!summary.Id) return undefined;
  const arn = summary.ARN ?? `arn:aws:cloudfront::${accountId}:distribution/${summary.Id}`;
  const origins = (config?.Origins?.Items ?? summary.Origins?.Items ?? []).slice(0, MAX_ORIGINS);
  const enabled = config?.Enabled ?? summary.Enabled;

  return {
    id: arn,
    label: 'CloudFrontDistribution',
    properties: {
      id: summary.Id,
      arn,
      account_id: accountId,
      status: summary.Status,
      enabled: enabled ?? undefined,
      comment: config?.Comment ?? summary.Comment ?? '',
      domain_name: summary.DomainName ?? '',
      aliases: strings((summary.Aliases?.Items ?? config?.Aliases?.Items)?.slice(0, MAX_ALIASES)),
      origin_domains: strings(origins.map((origin) => origin.DomainName)),
      origin_access_control_ids: strings(origins.map((origin) => origin.OriginAccessControlId)),
      origin_access_identity_ids: strings(
        origins.map((origin) => origin.S3OriginConfig?.OriginAccessIdentity).filter(Boolean)
      ),
      waf_web_acl_id: config?.WebACLId ?? summary.WebACLId ?? '',
      logging_bucket: config?.Logging?.Enabled ? (config.Logging.Bucket ?? '') : '',
      minimum_protocol_version:
        config?.ViewerCertificate?.MinimumProtocolVersion ??
        summary.ViewerCertificate?.MinimumProtocolVersion ??
        '',
      price_class: summary.PriceClass ?? config?.PriceClass,
      http_version: summary.HttpVersion ?? config?.HttpVersion,
      is_ipv6_enabled: config?.IsIPV6Enabled ?? summary.IsIPV6Enabled,
      default_root_object: config?.DefaultRootObject ?? '',
      // Derives is_internet_exposed in the exposure stage; an enabled
      // distribution is a public endpoint by construction.
      is_internet_facing: enabled === true,
    },
  };
}

export async function collectCloudFront(
  client: CloudFrontClient,
  accountId: string,
  concurrency = 4
): Promise<CloudFrontResult> {
  const summaries = await collectPaginated(
    (marker) => client.send(new ListDistributionsCommand(marker ? { Marker: marker } : {})),
    (page) => page.DistributionList?.Items,
    (page) => page.DistributionList?.NextMarker
  );

  const nodes = (
    await mapBounded(summaries, concurrency, async (summary): Promise<GraphNode | undefined> => {
      if (!summary.Id) return undefined;
      let config: DistributionConfig | undefined;
      try {
        config = (await client.send(new GetDistributionConfigCommand({ Id: summary.Id })))
          .DistributionConfig;
      } catch (error) {
        // Deleted between the list and the read: keep the summary-only node
        // so the tombstone/reconcile reconciliation sees it age out naturally.
        if (!isNoSuchDistribution(error)) throw error;
      }
      return cloudFrontDistributionNode(accountId, summary, config);
    })
  ).filter((node): node is GraphNode => Boolean(node));

  // Deterministic order regardless of the fan-out completion order.
  nodes.sort((a, b) => a.id.localeCompare(b.id, 'en'));

  const edges: GraphEdge[] = nodes.map((node) => ({
    from: `arn:aws:iam::${accountId}:root`,
    to: node.id,
    label: 'OWNS',
  }));

  return { nodes, edges };
}
