import { readFileSync } from 'fs';
import { resolve } from 'path';

const roleTemplate = readFileSync(
  resolve(__dirname, '../../../templates/SecurityGraphCollectorRole.yaml'),
  'utf8'
);

describe('organization collection infrastructure', () => {
  it('requires exact hub principals and controlled ExternalId without ReadOnlyAccess', () => {
    expect(roleTemplate).toContain('!Ref TrustedPrincipalArn');
    expect(roleTemplate).toContain('!Ref AdditionalTrustedPrincipalArn');
    expect(roleTemplate).toContain('StringEquals:');
    expect(roleTemplate).toContain('sts:ExternalId: !Ref ExternalId');
    expect(roleTemplate).not.toContain('role/*');
    expect(roleTemplate).not.toContain('ReadOnlyAccess');
    expect(roleTemplate).not.toMatch(/^\s+- [a-z0-9-]+:\*$/m);
    expect(roleTemplate).toContain('iam:ListGroupsForUser');
    // GetBucketEncryption is authorized by s3:GetEncryptionConfiguration; the API-shaped
    // name is not an IAM action and grants nothing.
    expect(roleTemplate).toContain('s3:GetEncryptionConfiguration');
    expect(roleTemplate).not.toContain('s3:GetBucketEncryption');
    expect(roleTemplate).toContain('CollectionPolicyV3');
    expect(roleTemplate).not.toContain('CollectionPolicyV2');
    expect(roleTemplate).toContain('iam:ListAccessKeys');
    expect(roleTemplate).toContain('iam:GenerateCredentialReport');
    expect(roleTemplate).toContain('kms:GetKeyRotationStatus');
    expect(roleTemplate).toContain('secretsmanager:GetResourcePolicy');
    expect(roleTemplate).toContain('ec2:DescribeFlowLogs');
    expect(roleTemplate).toContain('config:DescribeConfigurationRecorders');
    expect(roleTemplate).toContain('config:DescribeConfigurationRecorderStatus');
    expect(roleTemplate).toContain('config:DescribeDeliveryChannels');
    expect(roleTemplate).toContain('guardduty:ListDetectors');
    expect(roleTemplate).toContain('guardduty:GetAdministratorAccount');
    // Findings are read from the GuardDuty delegated administrator's detectors.
    expect(roleTemplate).toContain('guardduty:ListFindings');
    expect(roleTemplate).toContain('guardduty:GetFindings');
    expect(roleTemplate).toContain('securityhub:GetFindings');
    expect(roleTemplate).toContain('securityhub:GetEnabledStandards');
    expect(roleTemplate).toContain('cloudtrail:GetEventSelectors');
    expect(roleTemplate).toContain('logs:DescribeLogGroups');
    // CloudFront coverage (distributions + config): read-only, config scoped
    // to distribution ARNs. Also granted to the hub in khalifa-data/iam.tf.
    expect(roleTemplate).toContain('cloudfront:ListDistributions');
    expect(roleTemplate).toContain('cloudfront:GetDistributionConfig');
    // KSPM-lite for EKS: cluster children (addons, managed node groups) and
    // the cluster describe that carries logging/encryption/OIDC facts.
    expect(roleTemplate).toContain('eks:DescribeAddon');
    expect(roleTemplate).toContain('eks:DescribeNodegroup');
    expect(roleTemplate).toContain('eks:ListAddons');
    expect(roleTemplate).toContain('eks:ListNodegroups');
    // V3: the read permissions CIS 1.6, 1.19, 2.1.1, 2.2.1, 2.4.1, section 4 and
    // KH-2.6 need. Each is also granted to the hub in khalifa-data/iam.tf.
    for (const action of [
      'cloudwatch:DescribeAlarms',
      'logs:DescribeMetricFilters',
      'iam:ListVirtualMFADevices',
      'iam:ListServerCertificates',
      's3:GetBucketPolicy',
      // S3.20 skips buckets with a lifecycle configuration; CIS 2.1.2 records
      // that fact (GetBucketLifecycleConfiguration -> s3:GetLifecycleConfiguration).
      's3:GetLifecycleConfiguration',
      // CIS 2.1.4 passes on the account-level Block Public Access setting too.
      's3:GetAccountPublicAccessBlock',
      'ec2:GetEbsEncryptionByDefault',
      'ec2:DescribeVolumes',
      'elasticfilesystem:DescribeFileSystems',
    ]) {
      expect(roleTemplate).toContain(action);
    }
    // Resolves an EC2 instance profile to its role. Also granted to the hub
    // in khalifa-data/iam.tf.
    expect(roleTemplate).toContain('iam:ListInstanceProfiles');
    // Finds Lambda function URLs and invoke policies open to the internet.
    // Also granted to the hub in khalifa-data/iam.tf.
    expect(roleTemplate).toContain('lambda:ListFunctionUrlConfigs');
    expect(roleTemplate).toContain('lambda:GetPolicy');
    // Image-based functions are read once more for their stable image URI,
    // which links the function to its ContainerImage (RULE-003's image path).
    expect(roleTemplate).toContain('lambda:GetFunction');
    // Reads the CVEs RULE-003 and the exploitability factor consume; also
    // granted to the hub in khalifa-data/iam.tf.
    expect(roleTemplate).toContain('inspector2:ListFindings');
    // AI/agent inventory: Bedrock agents, knowledge bases, guardrails and
    // custom models; AgentCore agent runtimes; SageMaker endpoints, notebooks
    // and Studio domains. Also granted to the hub in khalifa-data/iam.tf, and
    // read-only by construction.
    for (const action of [
      'bedrock:ListAgents',
      'bedrock:GetAgent',
      'bedrock:ListAgentActionGroups',
      'bedrock:GetAgentActionGroup',
      'bedrock:ListAgentKnowledgeBases',
      'bedrock:ListKnowledgeBases',
      'bedrock:GetKnowledgeBase',
      'bedrock:ListDataSources',
      'bedrock:GetDataSource',
      'bedrock:ListGuardrails',
      'bedrock:ListCustomModels',
      'bedrock-agentcore:ListAgentRuntimes',
      'bedrock-agentcore:GetAgentRuntime',
      'sagemaker:ListEndpoints',
      'sagemaker:DescribeEndpoint',
      'sagemaker:DescribeEndpointConfig',
      'sagemaker:ListNotebookInstances',
      'sagemaker:DescribeNotebookInstance',
      'sagemaker:ListDomains',
      'sagemaker:DescribeDomain',
    ]) {
      expect(roleTemplate).toContain(action);
    }
    expect(roleTemplate).toContain('CreateCollectorRole');
    expect(roleTemplate).toMatch(/ExternalId:[\s\S]*?MinLength: 16/);
  });
});
