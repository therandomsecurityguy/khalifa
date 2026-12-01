import {
  DescribeAddonCommand,
  DescribeClusterCommand,
  DescribeNodegroupCommand,
  EKSClient,
  ListAddonsCommand,
  ListClustersCommand,
  ListNodegroupsCommand,
  type Addon,
  type Cluster,
  type Nodegroup,
} from '@aws-sdk/client-eks';
import { collectPaginated } from '../../shared/pagination';
import type { GraphEdge, GraphNode } from '../../shared/types';

// KSPM-lite for EKS (roadmap §4.4): the cluster's controls and its children.
// Alongside the endpoint exposure facts the collector always had, this reads
// control-plane logging, envelope encryption, the OIDC provider (the value
// IRSA role trusts carry — roles with an incoming TRUSTS edge whose
// principal_type is 'Federated' name this ARN), and every addon and managed
// node group with their versions and health. Read-only; Describe* failures on
// one child never fail the cluster.
export interface EksResult {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const MAX_ENCRYPTION_KEYS = 10;
const MAX_ISSUES = 10;

function isNotFound(error: unknown): boolean {
  return error instanceof Error && error.name === 'ResourceNotFoundException';
}

function strings(values: Array<string | undefined> | undefined): string[] {
  return [...new Set((values ?? []).filter((value): value is string => Boolean(value)))];
}

function healthMessages(issues: Array<{ message?: string }> | undefined): string[] {
  return strings((issues ?? []).map((issue) => issue.message)).slice(0, MAX_ISSUES);
}

export function eksClusterNode(accountId: string, cluster: Cluster): GraphNode | undefined {
  if (!cluster.name) return undefined;
  const region = cluster.arn?.split(':')[3] || 'us-east-1';
  const clusterArn = `arn:aws:eks:${region}:${accountId}:cluster/${cluster.name}`;
  const partition = clusterArn.split(':')[1] || 'aws';
  const vpcConfig = cluster.resourcesVpcConfig;
  const publicCidrs = vpcConfig?.publicAccessCidrs || [];
  const worldOpen =
    vpcConfig?.endpointPublicAccess === true &&
    (publicCidrs.length === 0 || publicCidrs.includes('0.0.0.0/0'));

  const loggingTypes = strings(
    (cluster.logging?.clusterLogging ?? [])
      .filter((entry) => entry.enabled === true)
      .flatMap((entry) => entry.types ?? [])
  ).sort();
  const encryptionKeyArns = strings(
    (cluster.encryptionConfig ?? []).map((config) => config.provider?.keyArn)
  ).slice(0, MAX_ENCRYPTION_KEYS);
  const issuer = cluster.identity?.oidc?.issuer;
  const oidcProviderArn =
    issuer && /^https:\/\/.+/.test(issuer)
      ? `arn:${partition}:iam::${accountId}:oidc-provider/${issuer.replace(/^https:\/\//, '')}`
      : '';

  return {
    id: clusterArn,
    label: 'EksCluster',
    properties: {
      id: cluster.name,
      arn: clusterArn,
      account_id: accountId,
      name: cluster.name,
      version: cluster.version,
      platform_version: cluster.platformVersion ?? '',
      status: cluster.status ?? '',
      endpoint_public_access: vpcConfig?.endpointPublicAccess === true,
      endpoint_private_access: vpcConfig?.endpointPrivateAccess === true,
      public_access_cidrs: publicCidrs,
      endpoint_world_open: worldOpen,
      vpc_id: vpcConfig?.vpcId,
      logging_types_enabled: loggingTypes,
      envelope_encryption_enabled: encryptionKeyArns.length > 0,
      encryption_kms_key_arns: encryptionKeyArns,
      oidc_issuer: issuer ?? '',
      oidc_provider_arn: oidcProviderArn,
    },
  };
}

export function eksAddonNode(addon: Addon): GraphNode | undefined {
  if (!addon.addonArn || !addon.addonName) return undefined;
  return {
    id: addon.addonArn,
    label: 'EksAddon',
    properties: {
      id: addon.addonName,
      arn: addon.addonArn,
      cluster_name: addon.clusterName ?? '',
      name: addon.addonName,
      version: addon.addonVersion ?? '',
      status: addon.status ?? '',
      publisher: addon.publisher ?? '',
      created_at: addon.createdAt?.toISOString(),
      modified_at: addon.modifiedAt?.toISOString(),
      health_issues: healthMessages(addon.health?.issues),
    },
  };
}

export function eksNodeGroupNode(accountId: string, nodegroup: Nodegroup): GraphNode | undefined {
  if (!nodegroup.nodegroupArn || !nodegroup.nodegroupName) return undefined;
  const region = nodegroup.nodegroupArn.split(':')[3] || 'us-east-1';
  const clusterArn = `arn:aws:eks:${region}:${accountId}:cluster/${nodegroup.clusterName}`;
  const scaling = nodegroup.scalingConfig;
  return {
    id: nodegroup.nodegroupArn,
    label: 'EksNodeGroup',
    properties: {
      id: nodegroup.nodegroupName,
      arn: nodegroup.nodegroupArn,
      account_id: accountId,
      cluster_arn: clusterArn,
      cluster_name: nodegroup.clusterName ?? '',
      name: nodegroup.nodegroupName,
      status: nodegroup.status ?? '',
      version: nodegroup.version ?? '',
      release_version: nodegroup.releaseVersion ?? '',
      ami_type: nodegroup.amiType ?? '',
      capacity_type: nodegroup.capacityType ?? '',
      instance_types: nodegroup.instanceTypes ?? [],
      node_role_arn: nodegroup.nodeRole ?? '',
      scaling_min_size: scaling?.minSize,
      scaling_max_size: scaling?.maxSize,
      scaling_desired_size: scaling?.desiredSize,
      disk_size: nodegroup.diskSize,
      created_at: nodegroup.createdAt?.toISOString(),
      modified_at: nodegroup.modifiedAt?.toISOString(),
      health_issues: healthMessages(nodegroup.health?.issues),
    },
  };
}

export async function collectEks(client: EKSClient, accountId: string): Promise<EksResult> {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];

  const clusters = await collectPaginated(
    (token) => client.send(new ListClustersCommand({ nextToken: token })),
    (page) => page.clusters,
    (page) => page.nextToken
  );

  for (const name of clusters) {
    let cluster: Cluster | undefined;
    try {
      cluster = (await client.send(new DescribeClusterCommand({ name }))).cluster;
    } catch (error) {
      // Deleted between the list and the read: the reconcile pass tombstones
      // what no longer exists.
      if (isNotFound(error)) continue;
      throw error;
    }
    const clusterNode = cluster ? eksClusterNode(accountId, cluster) : undefined;
    if (!clusterNode) continue;
    nodes.push(clusterNode);
    edges.push({ from: `arn:aws:iam::${accountId}:root`, to: clusterNode.id, label: 'OWNS' });

    const addonNames = await collectPaginated(
      (token) => client.send(new ListAddonsCommand({ clusterName: name, nextToken: token })),
      (page) => page.addons,
      (page) => page.nextToken
    );
    for (const addonName of addonNames) {
      let addon: Addon | undefined;
      try {
        addon = (await client.send(new DescribeAddonCommand({ clusterName: name, addonName })))
          .addon;
      } catch (error) {
        if (isNotFound(error)) continue;
        throw error;
      }
      const addonNode = addon ? eksAddonNode(addon) : undefined;
      if (addonNode) {
        nodes.push(addonNode);
        edges.push({ from: clusterNode.id, to: addonNode.id, label: 'HAS_ADDON' });
      }
    }

    const nodegroupNames = await collectPaginated(
      (token) => client.send(new ListNodegroupsCommand({ clusterName: name, nextToken: token })),
      (page) => page.nodegroups,
      (page) => page.nextToken
    );
    for (const nodegroupName of nodegroupNames) {
      let nodegroup: Nodegroup | undefined;
      try {
        nodegroup = (
          await client.send(new DescribeNodegroupCommand({ clusterName: name, nodegroupName }))
        ).nodegroup;
      } catch (error) {
        if (isNotFound(error)) continue;
        throw error;
      }
      const nodegroupNode = nodegroup ? eksNodeGroupNode(accountId, nodegroup) : undefined;
      if (nodegroupNode) {
        nodes.push(nodegroupNode);
        edges.push({ from: clusterNode.id, to: nodegroupNode.id, label: 'HAS_NODE_GROUP' });
      }
    }
  }

  return { nodes, edges };
}
