import type { GraphNode, GraphEdge } from '../../shared/types';

// RULE-003 reaches a container image from an internet-exposed workload through
// ContainerImage --RUNS_ON--> workload. The only workload kind Khalifa collects
// with a ground-truth image reference today is an image-based Lambda function
// (`Code.ImageUri`); ECS tasks and Kubernetes pods are not collected, so no
// fabricated links are made for them.
export function linkContainerImageWorkloads(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[]
): GraphEdge[] {
  const repositoryUriByArn = new Map<string, string>();
  for (const node of nodes) {
    if (node.label !== 'EcrRepository') continue;
    const uri = node.properties.uri;
    if (typeof uri === 'string' && uri.length > 0) repositoryUriByArn.set(node.id, uri);
  }
  if (repositoryUriByArn.size === 0) return [];

  const repositoryArnByImage = new Map<string, string>();
  for (const edge of edges) {
    if (edge.label === 'BELONGS_TO') repositoryArnByImage.set(edge.from, edge.to);
  }

  // Keyed by the two forms a Lambda image URI takes: `<repoUri>@<digest>` when
  // the function pins a digest, `<repoUri>:<tag>` when it pins a tag.
  const imageIdByUri = new Map<string, string>();
  for (const node of nodes) {
    if (node.label !== 'ContainerImage') continue;
    const repositoryArn = repositoryArnByImage.get(node.id);
    const repositoryUri = repositoryArn ? repositoryUriByArn.get(repositoryArn) : undefined;
    if (!repositoryUri) continue;
    const digest = node.properties.digest;
    if (typeof digest === 'string') imageIdByUri.set(`${repositoryUri}@${digest}`, node.id);
    const tag = node.properties.tag;
    if (typeof tag === 'string') imageIdByUri.set(`${repositoryUri}:${tag}`, node.id);
  }
  if (imageIdByUri.size === 0) return [];

  const links: GraphEdge[] = [];
  const seen = new Set<string>();
  for (const node of nodes) {
    if (node.label !== 'LambdaFunction') continue;
    if (node.properties.package_type !== 'Image') continue;
    const imageUri = node.properties.image_uri;
    if (typeof imageUri !== 'string') continue;
    const imageId = imageIdByUri.get(imageUri);
    if (!imageId || imageId === node.id) continue;
    const key = `${imageId}\0${node.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    links.push({ from: imageId, to: node.id, label: 'RUNS_ON' });
  }
  return links;
}
