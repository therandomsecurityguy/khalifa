import { linkContainerImageWorkloads } from './container-workload-links';
import type { GraphNode, GraphEdge } from '../../shared/types';

const REPO_ARN = 'arn:aws:ecr:us-east-1:111122223333:repository/payments';
const REPO_URI = '111122223333.dkr.ecr.us-east-1.amazonaws.com/payments';
const DIGEST = 'sha256:abcdef123456';
const IMAGE_ID = `${REPO_ARN}@${DIGEST}`;

function image(overrides: Partial<GraphNode> = {}): GraphNode {
  return {
    id: IMAGE_ID,
    label: 'ContainerImage',
    properties: { digest: DIGEST, tag: 'v1' },
    ...overrides,
  };
}

function repo(): GraphNode {
  return { id: REPO_ARN, label: 'EcrRepository', properties: { uri: REPO_URI } };
}

function lambda(properties: Record<string, unknown>): GraphNode {
  return {
    id: 'arn:aws:lambda:us-east-1:111122223333:function:api',
    label: 'LambdaFunction',
    properties: { name: 'api', ...properties },
  };
}

const belongsTo: GraphEdge = { from: IMAGE_ID, to: REPO_ARN, label: 'BELONGS_TO' };

describe('linkContainerImageWorkloads', () => {
  it('links an image-based Lambda to its image when the URI pins a tag', () => {
    const links = linkContainerImageWorkloads(
      [repo(), image(), lambda({ package_type: 'Image', image_uri: `${REPO_URI}:v1` })],
      [belongsTo]
    );

    expect(links).toEqual([
      {
        from: IMAGE_ID,
        to: 'arn:aws:lambda:us-east-1:111122223333:function:api',
        label: 'RUNS_ON',
      },
    ]);
  });

  it('links an image-based Lambda when the URI pins the digest', () => {
    const links = linkContainerImageWorkloads(
      [repo(), image(), lambda({ package_type: 'Image', image_uri: `${REPO_URI}@${DIGEST}` })],
      [belongsTo]
    );

    expect(links).toHaveLength(1);
  });

  it('makes no link for a zip function, an unknown tag, or a missing repository', () => {
    expect(
      linkContainerImageWorkloads(
        [repo(), image(), lambda({ package_type: 'Zip', image_uri: `${REPO_URI}:v1` })],
        [belongsTo]
      )
    ).toEqual([]);

    expect(
      linkContainerImageWorkloads(
        [repo(), image(), lambda({ package_type: 'Image', image_uri: `${REPO_URI}:v2` })],
        [belongsTo]
      )
    ).toEqual([]);

    expect(
      linkContainerImageWorkloads(
        [image(), lambda({ package_type: 'Image', image_uri: `${REPO_URI}:v1` })],
        [belongsTo]
      )
    ).toEqual([]);
  });

  it('emits one link when the same image is linked to the same function twice', () => {
    const links = linkContainerImageWorkloads(
      [repo(), image(), image(), lambda({ package_type: 'Image', image_uri: `${REPO_URI}:v1` })],
      [belongsTo, { ...belongsTo }]
    );

    expect(links).toHaveLength(1);
  });
});
