import type { ResourceInvolved } from './types';

/**
 * Deterministic remediation snippets (roadmap §5.6): curated per rule, rendered
 * from the issue's own resources where an identifier can be derived safely and
 * explicit placeholders otherwise. The one-line hint says what to do; the
 * snippet is the first command of doing it; the fix simulation ranks which hop
 * clears the most paths. Advisory only — nothing here is ever applied by
 * Khalifa, and the set is pinned reviewed data like the other load-bearing
 * mappings.
 */
export interface RemediationSnippet {
  id: string;
  label: string;
  language: 'bash' | 'hcl';
  body: string;
}

export interface IssueRemediation {
  note: string;
  snippets: RemediationSnippet[];
}

export const REMEDIATION_NOTE =
  'Advisory only. Review and adapt in your environment before running; Khalifa never applies these changes.';

// A value substituted into a snippet must be boring; anything else falls back
// to an explicit placeholder, so a resource name can never smuggle shell
// metacharacters, quotes or whitespace into a command.
const SAFE_VALUE = /^[A-Za-z0-9][A-Za-z0-9._:/@=+-]*$/;

function safeValue(value: string | undefined, placeholder: string): string {
  const trimmed = value?.trim();
  return trimmed && SAFE_VALUE.test(trimmed) ? trimmed : placeholder;
}

interface SnippetContext {
  user: string;
  accessKey: string;
  securityGroup: string;
  bucket: string;
  dbInstance: string;
  kmsKey: string;
  eksCluster: string;
  vpc: string;
  instance: string;
  functionName: string;
  notebook: string;
  agent: string;
  region: string;
}

function firstOf(resources: ResourceInvolved[], types: string[]): ResourceInvolved | undefined {
  return resources.find((resource) => types.includes(resource.resourceType));
}

function arnSegment(resource: ResourceInvolved | undefined, marker: string): string | undefined {
  const index = resource?.resourceId.indexOf(marker) ?? -1;
  if (!resource || index < 0) return undefined;
  return resource.resourceId.slice(index + marker.length).split('/')[0];
}

function lastSegment(value: string | undefined): string | undefined {
  return value?.split('/').filter(Boolean).pop();
}

function contextFrom(resources: ResourceInvolved[]): SnippetContext {
  const user = firstOf(resources, ['IamUser']);
  const accessKey = firstOf(resources, ['AccessKey']);
  const securityGroup = firstOf(resources, ['SecurityGroup']);
  const bucket = firstOf(resources, ['S3Bucket']);
  const db = firstOf(resources, ['RdsInstance']);
  const kms = firstOf(resources, ['KmsKey']);
  const eks = firstOf(resources, ['EksCluster']);
  const vpc = firstOf(resources, ['Vpc']);
  const instance = firstOf(resources, ['Ec2Instance']);
  const lambdaFn = firstOf(resources, ['LambdaFunction']);
  const notebook = firstOf(resources, ['AiNotebook']);
  const agent = firstOf(resources, ['AiAgent', 'BedrockAgent']);
  const region = resources.find((resource) => resource.region)?.region;

  const groupId = /^sg-[0-9a-f]+$/.test(securityGroup?.resourceName ?? '')
    ? securityGroup?.resourceName
    : arnSegment(securityGroup, 'security-group/');
  const instanceId = /^i-[0-9a-f]+$/.test(instance?.resourceName ?? '')
    ? instance?.resourceName
    : arnSegment(instance, 'instance/');

  return {
    user: safeValue(
      user?.resourceName ?? lastSegment(user?.resourceId.split(':user/')[1]),
      '<user-name>'
    ),
    accessKey: safeValue(
      accessKey?.resourceName ?? arnSegment(accessKey, 'access-key/'),
      '<access-key-id>'
    ),
    securityGroup: safeValue(groupId, '<security-group-id>'),
    bucket: safeValue(bucket?.resourceName ?? arnSegment(bucket, ':::'), '<bucket-name>'),
    dbInstance: safeValue(db?.resourceName ?? arnSegment(db, ':db:'), '<db-instance-identifier>'),
    kmsKey: safeValue(kms?.resourceName ?? kms?.resourceId, '<key-id>'),
    eksCluster: safeValue(eks?.resourceName ?? arnSegment(eks, ':cluster/'), '<cluster-name>'),
    vpc: safeValue(vpc?.resourceName ?? arnSegment(vpc, ':vpc/'), '<vpc-id>'),
    instance: safeValue(instanceId, '<instance-id>'),
    functionName: safeValue(lambdaFn?.resourceName ?? lambdaFn?.resourceId, '<function-name>'),
    notebook: safeValue(notebook?.resourceName, '<notebook-name>'),
    agent: safeValue(
      arnSegment(agent, ':agent/') ?? arnSegment(agent, 'runtime/') ?? agent?.resourceName,
      '<agent-id>'
    ),
    region: safeValue(region, '<region>'),
  };
}

interface SnippetTemplate {
  id: string;
  label: string;
  language?: 'bash' | 'hcl';
  render: (context: SnippetContext) => string;
}

// Snippets exist only where the standard fix is deterministic for the rule;
// stateful or judgement-heavy rules keep the one-line hint and no commands.
const SNIPPETS: Record<string, SnippetTemplate[]> = {
  'RULE-002': [
    {
      id: 'revoke-admin-ingress',
      label: 'AWS CLI — revoke the world-open SSH/RDP ingress',
      render: (c) => `# Use --port 3389 for RDP and --cidr ::/0 when the open range is IPv6.
aws ec2 revoke-security-group-ingress \\
  --group-id ${c.securityGroup} \\
  --protocol tcp --port 22 --cidr 0.0.0.0/0`,
    },
  ],
  'RULE-007': [
    {
      id: 'block-public-access',
      label: 'AWS CLI — block public access on the bucket',
      render: (c) => `aws s3api put-public-access-block \\
  --bucket ${c.bucket} \\
  --public-access-block-configuration \\
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`,
    },
    {
      id: 'block-public-access-terraform',
      label: 'Terraform — bucket public access block',
      language: 'hcl',
      render: (c) => `resource "aws_s3_bucket_public_access_block" "this" {
  bucket = "${c.bucket}"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
    },
  ],
  'RULE-008': [
    {
      id: 'make-private',
      label: 'AWS CLI — remove public accessibility from the instance',
      render: (c) => `aws rds modify-db-instance \\
  --db-instance-identifier ${c.dbInstance} \\
  --no-publicly-accessible \\
  --apply-immediately`,
    },
  ],
  'RULE-011': [
    {
      id: 'block-public-access',
      label: 'AWS CLI — block public access before reviewing the classified objects',
      render: (c) => `aws s3api put-public-access-block \\
  --bucket ${c.bucket} \\
  --public-access-block-configuration \\
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
# Then review or move the objects DSPM classified as restricted or secret.`,
    },
  ],
  'RULE-013': [
    {
      id: 'deactivate-stale-key',
      label: 'AWS CLI — deactivate the stale key',
      render: (c) => `aws iam update-access-key \\
  --user-name ${c.user} \\
  --access-key-id ${c.accessKey} \\
  --status Inactive`,
    },
  ],
  'RULE-014': [
    {
      id: 'deactivate-unused-key',
      label: 'AWS CLI — deactivate the unused key',
      render: (c) => `aws iam update-access-key \\
  --user-name ${c.user} \\
  --access-key-id ${c.accessKey} \\
  --status Inactive`,
    },
    {
      id: 'delete-unused-key',
      label: 'AWS CLI — delete it once nothing uses it',
      render: (c) => `# Run only after the key stayed Inactive without breaking a workload.
aws iam delete-access-key \\
  --user-name ${c.user} \\
  --access-key-id ${c.accessKey}`,
    },
  ],
  'RULE-015': [
    {
      id: 'remove-console-access',
      label: 'AWS CLI — remove console access (after enrolling MFA or offboarding)',
      render: (c) => `aws iam delete-login-profile --user-name ${c.user}`,
    },
  ],
  'RULE-017': [
    {
      id: 'enable-guardduty',
      label: 'AWS CLI — enable GuardDuty where it is missing',
      render: (c) => `# Run in each collected region missing GuardDuty, or let the delegated
# administrator auto-enable it for the account.
aws guardduty create-detector --enable --region ${c.region}`,
    },
  ],
  'RULE-019': [
    {
      id: 'private-endpoint',
      label: 'AWS CLI — close the public API endpoint',
      render: (c) => `aws eks update-cluster-config \\
  --name ${c.eksCluster} \\
  --resources-vpc-config endpointPublicAccess=false,endpointPrivateAccess=true`,
    },
    {
      id: 'private-endpoint-terraform',
      label: 'Terraform — cluster VPC config',
      language: 'hcl',
      render: () => `resource "aws_eks_cluster" "this" {
  vpc_config {
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}`,
    },
  ],
  'RULE-024': [
    {
      id: 'require-imdsv2',
      label: 'AWS CLI — require IMDSv2 on the instance',
      render: (c) => `aws ec2 modify-instance-metadata-options \\
  --instance-id ${c.instance} \\
  --http-tokens required \\
  --http-endpoint enabled`,
    },
    {
      id: 'require-imdsv2-terraform',
      label: 'Terraform — instance metadata options',
      language: 'hcl',
      render: () => `resource "aws_instance" "this" {
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}`,
    },
  ],
  'RULE-025': [
    {
      id: 'create-analyzer',
      label: 'AWS CLI — create an account analyzer in the region',
      render: () => `# IAM Access Analyzer is regional; run this in each collected region.
aws accessanalyzer create-analyzer \\
  --analyzer-name khalifa-external-access \\
  --type ACCOUNT`,
    },
  ],
  'RULE-026': [
    {
      id: 'enable-rotation',
      label: 'AWS CLI — enable automatic key rotation',
      render: (c) => `aws kms enable-key-rotation --key-id ${c.kmsKey}`,
    },
  ],
  'RULE-027': [
    {
      id: 'enable-flow-logs',
      label: 'AWS CLI — enable VPC flow logs',
      render: (c) => `# Replace the two placeholders with the central logging group and the
# flow-logs delivery role.
aws ec2 create-flow-logs \\
  --resource-type VPC \\
  --resource-ids ${c.vpc} \\
  --traffic-type ALL \\
  --log-destination-type cloud-watch-logs \\
  --log-group-name <flow-log-group> \\
  --deliver-logs-permission-arn <flow-log-role-arn>`,
    },
  ],
  'RULE-028': [
    {
      id: 'start-recorder',
      label: 'AWS CLI — start the Config recorder',
      render: () => `# Confirm the recorder's delivery channel points at the expected bucket.
aws configservice start-configuration-recorder \\
  --configuration-recorder-name default`,
    },
  ],
  'RULE-031': [
    {
      id: 'deactivate-admin-key',
      label: 'AWS CLI — deactivate the admin key',
      render: (c) => `aws iam update-access-key \\
  --user-name ${c.user} \\
  --access-key-id ${c.accessKey} \\
  --status Inactive`,
    },
  ],
  'RULE-038': [
    {
      id: 'attach-guardrail',
      label: 'AWS CLI — attach a published guardrail to the agent',
      render: (c) => `# Publish the guardrail first, then reference its published version.
aws bedrock-agent update-agent \\
  --agent-id ${c.agent} \\
  --guardrail-configuration '{"guardrailIdentifier":"<guardrail-id>","guardrailVersion":"<version>"}'`,
    },
  ],
  'RULE-039': [
    {
      id: 'block-public-access',
      label: 'AWS CLI — block public access on the knowledge base bucket',
      render: (c) => `aws s3api put-public-access-block \\
  --bucket ${c.bucket} \\
  --public-access-block-configuration \\
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
# Check account-level Block Public Access too if the bucket stays reachable.`,
    },
  ],
  'RULE-040': [
    {
      id: 'disable-direct-internet',
      label: 'AWS CLI — disable direct internet access',
      render: (c) => `aws sagemaker update-notebook-instance \\
  --notebook-instance-name ${c.notebook} \\
  --direct-internet-access Disabled`,
    },
  ],
};

export function buildIssueRemediation(
  ruleId: string,
  resources: ResourceInvolved[] = []
): IssueRemediation {
  const templates = SNIPPETS[ruleId] ?? [];
  const context = contextFrom(resources);
  return {
    note: REMEDIATION_NOTE,
    snippets: templates.map((template) => ({
      id: template.id,
      label: template.label,
      language: template.language ?? 'bash',
      body: template.render(context),
    })),
  };
}

/** Reviewed rule coverage, pinned by remediation.test.ts. */
export const REMEDIATION_RULES = Object.freeze(Object.keys(SNIPPETS));
