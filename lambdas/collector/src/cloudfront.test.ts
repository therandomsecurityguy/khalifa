import { CloudFrontClient } from '@aws-sdk/client-cloudfront';
import { collectCloudFront, cloudFrontDistributionNode } from './cloudfront';

const ACCOUNT = '111122223333';
const DIST_ID = 'E1234ABCDEFGH';
const DIST_ARN = `arn:aws:cloudfront::${ACCOUNT}:distribution/${DIST_ID}`;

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

const summary = (overrides: Record<string, unknown> = {}) => ({
  Id: DIST_ID,
  ARN: DIST_ARN,
  Status: 'Deployed',
  DomainName: 'd111111abcdef8.cloudfront.net',
  Enabled: true,
  Comment: 'app edge',
  Aliases: { Quantity: 1, Items: ['app.example.com'] },
  PriceClass: 'PriceClass_100',
  HttpVersion: 'http2and3',
  IsIPV6Enabled: true,
  WebACLId: 'arn:aws:wafv2:us-east-1:111122223333:global/webacl/app/abc',
  ...overrides,
});

const config = (overrides: Record<string, unknown> = {}) => ({
  Enabled: true,
  Comment: 'app edge',
  WebACLId: 'arn:aws:wafv2:us-east-1:111122223333:global/webacl/app/abc',
  Aliases: { Quantity: 1, Items: ['app.example.com'] },
  DefaultRootObject: 'index.html',
  ViewerCertificate: { MinimumProtocolVersion: 'TLSv1.2_2021' },
  Logging: { Enabled: true, Bucket: 'logs.s3.amazonaws.com' },
  Origins: {
    Quantity: 2,
    Items: [
      {
        Id: 'app-assets',
        DomainName: 'app-assets.s3.us-east-1.amazonaws.com',
        OriginAccessControlId: 'EOC123',
      },
      {
        Id: 'legacy',
        DomainName: 'legacy.example.com',
        S3OriginConfig: { OriginAccessIdentity: 'origin-access-identity/cloudfront/EOP123' },
      },
    ],
  },
  ...overrides,
});

describe('collectCloudFront', () => {
  it('emits a distribution node with origins, WAF, certificate, OAC/OAI, and the exposure flag', async () => {
    const client = createMockClient({
      ListDistributionsCommand: () => ({ DistributionList: { Items: [summary()] } }),
      GetDistributionConfigCommand: () => ({ DistributionConfig: config() }),
    }) as CloudFrontClient;

    const { nodes, edges } = await collectCloudFront(client, ACCOUNT);

    expect(nodes).toHaveLength(1);
    expect(nodes[0].label).toBe('CloudFrontDistribution');
    expect(nodes[0].id).toBe(DIST_ARN);
    expect(nodes[0].properties).toMatchObject({
      id: DIST_ID,
      account_id: ACCOUNT,
      status: 'Deployed',
      enabled: true,
      comment: 'app edge',
      domain_name: 'd111111abcdef8.cloudfront.net',
      aliases: ['app.example.com'],
      origin_domains: ['app-assets.s3.us-east-1.amazonaws.com', 'legacy.example.com'],
      origin_access_control_ids: ['EOC123'],
      origin_access_identity_ids: ['origin-access-identity/cloudfront/EOP123'],
      waf_web_acl_id: 'arn:aws:wafv2:us-east-1:111122223333:global/webacl/app/abc',
      logging_bucket: 'logs.s3.amazonaws.com',
      minimum_protocol_version: 'TLSv1.2_2021',
      default_root_object: 'index.html',
      price_class: 'PriceClass_100',
      is_internet_facing: true,
    });
    // No origin edges: an OAC/OAI origin leaves the bucket private, so a
    // traversable edge would claim exposure the bucket does not have.
    expect(edges).toEqual([{ from: `arn:aws:iam::${ACCOUNT}:root`, to: DIST_ARN, label: 'OWNS' }]);
  });

  it('marks a disabled distribution as not internet-facing', async () => {
    const client = createMockClient({
      ListDistributionsCommand: () => ({
        DistributionList: { Items: [summary({ Enabled: false })] },
      }),
      GetDistributionConfigCommand: () => ({ DistributionConfig: config({ Enabled: false }) }),
    }) as CloudFrontClient;

    const { nodes } = await collectCloudFront(client, ACCOUNT);
    expect(nodes[0].properties.is_internet_facing).toBe(false);
    expect(nodes[0].properties.enabled).toBe(false);
  });

  it('paginates the list and sorts nodes deterministically', async () => {
    const other = {
      ...summary(),
      Id: 'E0000AAAAAAA',
      ARN: `arn:aws:cloudfront::${ACCOUNT}:distribution/E0000AAAAAAA`,
    };
    let call = 0;
    const client = createMockClient({
      ListDistributionsCommand: (input) => {
        call += 1;
        if (call === 1) {
          expect(input.Marker).toBeUndefined();
          return { DistributionList: { Items: [summary()], NextMarker: 'page-2' } };
        }
        expect(input.Marker).toBe('page-2');
        return { DistributionList: { Items: [other] } };
      },
      GetDistributionConfigCommand: () => ({ DistributionConfig: config() }),
    }) as CloudFrontClient;

    const { nodes } = await collectCloudFront(client, ACCOUNT);
    expect(nodes.map((node) => node.id)).toEqual([
      `arn:aws:cloudfront::${ACCOUNT}:distribution/E0000AAAAAAA`,
      DIST_ARN,
    ]);
  });

  it('keeps the summary-only node when the config disappears mid-collection', async () => {
    const gone = new Error('gone');
    gone.name = 'NoSuchDistribution';
    const client = createMockClient({
      ListDistributionsCommand: () => ({ DistributionList: { Items: [summary()] } }),
      GetDistributionConfigCommand: () => {
        throw gone;
      },
    }) as CloudFrontClient;

    const { nodes } = await collectCloudFront(client, ACCOUNT);
    expect(nodes).toHaveLength(1);
    expect(nodes[0].properties.waf_web_acl_id).toBe(
      'arn:aws:wafv2:us-east-1:111122223333:global/webacl/app/abc'
    );
    expect(nodes[0].properties.is_internet_facing).toBe(true);
  });

  it('propagates other read errors instead of emitting a hollow node set', async () => {
    const denied = new Error('AccessDenied');
    const client = createMockClient({
      ListDistributionsCommand: () => ({ DistributionList: { Items: [summary()] } }),
      GetDistributionConfigCommand: () => {
        throw denied;
      },
    }) as CloudFrontClient;

    await expect(collectCloudFront(client, ACCOUNT)).rejects.toThrow('AccessDenied');
  });

  it('bounds the alias list', () => {
    const node = cloudFrontDistributionNode(
      ACCOUNT,
      summary({
        Aliases: {
          Quantity: 150,
          Items: Array.from({ length: 150 }, (_v, i) => `alias-${i}.example.com`),
        },
      }) as never,
      undefined
    );
    expect(node?.properties.aliases).toHaveLength(100);
  });

  it('skips list entries without an id', async () => {
    const client = createMockClient({
      ListDistributionsCommand: () => ({ DistributionList: { Items: [{ Status: 'InProgress' }] } }),
      GetDistributionConfigCommand: () => ({ DistributionConfig: config() }),
    }) as CloudFrontClient;

    const { nodes, edges } = await collectCloudFront(client, ACCOUNT);
    expect(nodes).toHaveLength(0);
    expect(edges).toHaveLength(0);
  });
});
