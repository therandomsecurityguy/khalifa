import { EKSClient } from '@aws-sdk/client-eks';
import { collectEks, eksAddonNode, eksClusterNode, eksNodeGroupNode } from './eks';

const ACCOUNT = '111122223333';
const REGION = 'us-west-2';
const CLUSTER_ARN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod`;

function createMockClient(responses: {
  [commandName: string]: (input: Record<string, unknown>) => unknown;
}): unknown {
  const send = jest.fn(async (command: { constructor: { name: string } }) => {
    const handler = responses[command.constructor.name];
    if (!handler) {
      throw new Error(`Unexpected command in test: ${command.constructor.name}`);
    }
    return handler((command as unknown as { input: Record<string, unknown> }).input || {});
  });
  return { send };
}

function notFound(): Error {
  const error = new Error('not found');
  error.name = 'ResourceNotFoundException';
  return error;
}

const cluster = (overrides: Record<string, unknown> = {}) => ({
  name: 'prod',
  arn: CLUSTER_ARN,
  version: '1.31',
  platformVersion: 'eks.12',
  status: 'ACTIVE',
  resourcesVpcConfig: {
    vpcId: 'vpc-1',
    endpointPublicAccess: true,
    endpointPrivateAccess: true,
    publicAccessCidrs: ['203.0.113.0/24'],
  },
  logging: {
    clusterLogging: [
      { types: ['api', 'audit'], enabled: true },
      { types: ['authenticator', 'controllerManager', 'scheduler'], enabled: false },
    ],
  },
  encryptionConfig: [
    { resources: ['secrets'], provider: { keyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/one` } },
  ],
  identity: {
    oidc: { issuer: `https://oidc.eks.${REGION}.amazonaws.com/id/ABCDEF012345` },
  },
  ...overrides,
});

const addon = (overrides: Record<string, unknown> = {}) => ({
  addonName: 'vpc-cni',
  addonArn: `arn:aws:eks:${REGION}:${ACCOUNT}:addon/prod/vpc-cni/abc-123`,
  clusterName: 'prod',
  addonVersion: 'v1.16.0-eksbuild.1',
  status: 'ACTIVE',
  publisher: 'eks',
  createdAt: new Date('2026-01-05T00:00:00Z'),
  modifiedAt: new Date('2026-06-01T00:00:00Z'),
  health: {
    issues: [{ message: 'Degraded: needs restart' }, { message: 'Degraded: needs restart' }],
  },
  ...overrides,
});

const nodegroup = (overrides: Record<string, unknown> = {}) => ({
  nodegroupName: 'workers',
  nodegroupArn: `arn:aws:eks:${REGION}:${ACCOUNT}:nodegroup/prod/workers/def-456`,
  clusterName: 'prod',
  status: 'ACTIVE',
  version: '1.31',
  releaseVersion: '1.31.0-20260101',
  amiType: 'AL2023_x86_64_STANDARD',
  capacityType: 'ON_DEMAND',
  instanceTypes: ['m6i.large'],
  nodeRole: `arn:aws:iam::${ACCOUNT}:role/eks-node-role`,
  scalingConfig: { minSize: 1, maxSize: 4, desiredSize: 2 },
  diskSize: 50,
  createdAt: new Date('2026-01-05T00:00:00Z'),
  modifiedAt: new Date('2026-06-01T00:00:00Z'),
  health: { issues: [] },
  ...overrides,
});

describe('eksClusterNode', () => {
  it('carries the endpoint facts, logging, encryption, and the OIDC provider ARN', () => {
    const node = eksClusterNode(ACCOUNT, cluster() as never);
    expect(node).toMatchObject({
      id: CLUSTER_ARN,
      label: 'EksCluster',
      properties: {
        version: '1.31',
        platform_version: 'eks.12',
        endpoint_public_access: true,
        endpoint_private_access: true,
        public_access_cidrs: ['203.0.113.0/24'],
        endpoint_world_open: false,
        vpc_id: 'vpc-1',
        logging_types_enabled: ['api', 'audit'],
        envelope_encryption_enabled: true,
        encryption_kms_key_arns: [`arn:aws:kms:${REGION}:${ACCOUNT}:key/one`],
        oidc_issuer: `https://oidc.eks.${REGION}.amazonaws.com/id/ABCDEF012345`,
        oidc_provider_arn: `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/ABCDEF012345`,
      },
    });
  });

  it('flags a world-open endpoint and an unencrypted, unlogged cluster honestly', () => {
    const node = eksClusterNode(
      ACCOUNT,
      cluster({
        resourcesVpcConfig: {
          vpcId: 'vpc-1',
          endpointPublicAccess: true,
          endpointPrivateAccess: false,
          publicAccessCidrs: ['0.0.0.0/0'],
        },
        logging: { clusterLogging: [] },
        encryptionConfig: [],
        identity: {},
      }) as never
    );
    expect(node?.properties).toMatchObject({
      endpoint_world_open: true,
      logging_types_enabled: [],
      envelope_encryption_enabled: false,
      encryption_kms_key_arns: [],
      oidc_provider_arn: '',
    });
  });
});

describe('collectEks', () => {
  it('emits the cluster with its addons and managed node groups', async () => {
    const client = createMockClient({
      ListClustersCommand: () => ({ clusters: ['prod'] }),
      DescribeClusterCommand: () => ({ cluster: cluster() }),
      ListAddonsCommand: () => ({ addons: ['vpc-cni'] }),
      DescribeAddonCommand: () => ({ addon: addon() }),
      ListNodegroupsCommand: () => ({ nodegroups: ['workers'] }),
      DescribeNodegroupCommand: () => ({ nodegroup: nodegroup() }),
    }) as EKSClient;

    const { nodes, edges } = await collectEks(client, ACCOUNT);

    expect(nodes.map((node) => node.label)).toEqual(['EksCluster', 'EksAddon', 'EksNodeGroup']);
    const [clusterNode, addonNode, nodegroupNode] = nodes;
    expect(addonNode.properties).toMatchObject({
      name: 'vpc-cni',
      version: 'v1.16.0-eksbuild.1',
      status: 'ACTIVE',
      publisher: 'eks',
      health_issues: ['Degraded: needs restart'],
    });
    expect(nodegroupNode.properties).toMatchObject({
      name: 'workers',
      node_role_arn: `arn:aws:iam::${ACCOUNT}:role/eks-node-role`,
      instance_types: ['m6i.large'],
      scaling_min_size: 1,
      scaling_max_size: 4,
      scaling_desired_size: 2,
      ami_type: 'AL2023_x86_64_STANDARD',
      health_issues: [],
    });
    expect(edges).toEqual([
      { from: `arn:aws:iam::${ACCOUNT}:root`, to: clusterNode.id, label: 'OWNS' },
      { from: clusterNode.id, to: addonNode.id, label: 'HAS_ADDON' },
      { from: clusterNode.id, to: nodegroupNode.id, label: 'HAS_NODE_GROUP' },
    ]);
  });

  it('paginates the child lists', async () => {
    const addonPage: Record<string, unknown> = {};
    let addonCalls = 0;
    const client = createMockClient({
      ListClustersCommand: () => ({ clusters: ['prod'] }),
      DescribeClusterCommand: () => ({ cluster: cluster() }),
      ListAddonsCommand: (input) => {
        addonCalls += 1;
        if (input.nextToken === 'page-2') return { addons: ['coredns'] };
        return { addons: ['vpc-cni'], nextToken: 'page-2' };
      },
      DescribeAddonCommand: (input) => ({
        addon: addon({ addonName: input.addonName, addonArn: `${CLUSTER_ARN}/{input.addonName}` }),
      }),
      ListNodegroupsCommand: () => ({ nodegroups: [] }),
    }) as EKSClient;
    void addonPage;

    const { nodes } = await collectEks(client, ACCOUNT);
    expect(addonCalls).toBe(2);
    expect(nodes.filter((node) => node.label === 'EksAddon')).toHaveLength(2);
  });

  it('skips children (and a deleted cluster) that disappear mid-collection', async () => {
    const client = createMockClient({
      ListClustersCommand: () => ({ clusters: ['prod', 'gone'] }),
      DescribeClusterCommand: (input) => {
        if (input.name === 'gone') throw notFound();
        return { cluster: cluster() };
      },
      ListAddonsCommand: () => ({ addons: ['vanished'] }),
      DescribeAddonCommand: () => {
        throw notFound();
      },
      ListNodegroupsCommand: () => ({ nodegroups: ['vanished'] }),
      DescribeNodegroupCommand: () => {
        throw notFound();
      },
    }) as EKSClient;

    const { nodes, edges } = await collectEks(client, ACCOUNT);
    expect(nodes.map((node) => node.label)).toEqual(['EksCluster']);
    expect(edges).toHaveLength(1);
  });

  it('propagates unexpected read errors so the stage is recorded as failed', async () => {
    const client = createMockClient({
      ListClustersCommand: () => ({ clusters: ['prod'] }),
      DescribeClusterCommand: () => {
        throw new Error('AccessDenied');
      },
    }) as EKSClient;

    await expect(collectEks(client, ACCOUNT)).rejects.toThrow('AccessDenied');
  });
});

describe('child node builders', () => {
  it('rejects children without an ARN or name', () => {
    expect(eksAddonNode({ addonName: 'x' } as never)).toBeUndefined();
    expect(eksNodeGroupNode(ACCOUNT, { nodegroupName: 'x' } as never)).toBeUndefined();
    expect(eksClusterNode(ACCOUNT, {} as never)).toBeUndefined();
  });
});
