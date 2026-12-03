import type {
  DataAssetDetail,
  DataCategory,
  DataScanEngine,
  DataScanErrorType,
  DataSecurityAsset,
  DataTypeSummary,
} from '@/types';

const DATA_TYPE_LABELS: Record<string, string> = {
  aws_access_key: 'AWS access key',
  aws_secret_key: 'AWS secret key',
  gcp_service_account: 'GCP service account key',
  private_key: 'Private key',
  github_token: 'GitHub token',
  slack_token: 'Slack token',
  stripe_key: 'Stripe key',
  jwt: 'JSON web token',
  high_entropy_secret: 'High-entropy secret',
  credit_card: 'Credit card number',
  ssn: 'US Social Security number',
  email: 'Email address',
  phone: 'Phone number',
  gcp_api_key: 'Google Cloud API key',
  http_basic_auth: 'HTTP Basic credentials',
  huggingface_token: 'Hugging Face token',
  wandb_api_key: 'Weights & Biases API key',
  openai_api_key: 'OpenAI API key',
  anthropic_api_key: 'Anthropic API key',
  ai_service_key: 'AI service API key',
  cloudflare_api_token: 'Cloudflare API token',
  vault_token: 'Vault token',
  terraform_cloud_token: 'Terraform Cloud token',
  onepassword_token: '1Password service account token',
  datadog_api_key: 'Datadog key',
  sentry_token: 'Sentry token',
  grafana_token: 'Grafana token',
  saas_api_token: 'SaaS API token',
  okta_api_token: 'Okta API token',
  database_credentials: 'Database password in a connection string',
  kubeconfig_credentials: 'Kubeconfig client key',
  azure_storage_key: 'Azure storage key',
  databricks_token: 'Databricks token',
  gitlab_token: 'GitLab token',
  package_registry_token: 'Package registry token',
  slack_webhook: 'Slack webhook URL',
  llm_conversation: 'Prompts and completions',
  embeddings: 'Embedding vectors',
  model_weights: 'Model weights',
  pickled_model: 'Pickle-based model file',
  card_magnetic_stripe: 'Card magnetic stripe data',
  card_security_code: 'Card security code',
  card_expiration: 'Card expiration date',
  bank_account: 'Bank account number',
  national_id: 'National ID number',
  tax_id: 'Taxpayer ID',
  passport_number: 'Passport number',
  drivers_license: "Driver's license number",
  date_of_birth: 'Date of birth',
  full_name: 'Full name',
  address: 'Mailing address',
  gps_coordinates: 'GPS coordinates',
  vehicle_id: 'Vehicle identification number',
  http_cookie: 'HTTP cookie',
  health_insurance_number: 'Health insurance number',
  medicare_id: 'Medicare ID',
  dea_number: 'DEA registration number',
  npi_number: 'National Provider Identifier',
  drug_code: 'National Drug Code',
  procedure_code: 'HCPCS procedure code',
  medical_device_id: 'Medical device identifier',
};

// The AWS service each resource type belongs to.
const ASSET_TYPE_LABELS: Record<string, string> = {
  S3Bucket: 'S3',
  LambdaFunction: 'Lambda',
  RdsInstance: 'RDS',
  DynamoDBTable: 'DynamoDB',
  RedshiftCluster: 'Redshift',
  OpenSearchDomain: 'OpenSearch',
  ElastiCacheCluster: 'ElastiCache',
  Ec2Instance: 'EC2',
};

export const CATEGORY_LABELS: Record<DataCategory, string> = {
  secrets: 'Secrets',
  prompts: 'Prompt data',
  ai: 'AI data',
  pci: 'PCI',
  financial: 'Financial',
  pii: 'PII',
  phi: 'Health',
};

export const CATEGORIES = Object.keys(CATEGORY_LABELS) as DataCategory[];

export function dataTypeLabel(type: string): string {
  return Object.prototype.hasOwnProperty.call(DATA_TYPE_LABELS, type)
    ? DATA_TYPE_LABELS[type]
    : type;
}

export function assetTypeLabel(type: string): string {
  return Object.prototype.hasOwnProperty.call(ASSET_TYPE_LABELS, type)
    ? ASSET_TYPE_LABELS[type]
    : type;
}

export interface ScanCoverage {
  macie: number;
  regex: number;
  objectsSampled: number;
  skippedKms: number;
  lastScan: string | null;
}

// What the scans behind these findings covered. Only assets with a finding
// count: the scanner records nothing for an asset where it found nothing.
export function scanCoverage(assets: DataSecurityAsset[]): ScanCoverage {
  const coverage: ScanCoverage = {
    macie: 0,
    regex: 0,
    objectsSampled: 0,
    skippedKms: 0,
    lastScan: null,
  };
  for (const { finding } of assets) {
    if (!finding) continue;
    if (finding.engine === 'macie') coverage.macie += 1;
    if (finding.engine === 'regex') coverage.regex += 1;
    coverage.objectsSampled += finding.sampleSize;
    coverage.skippedKms += finding.skippedKms;
    const scanned = finding.scannedAt ? Date.parse(finding.scannedAt) : NaN;
    if (
      Number.isFinite(scanned) &&
      (!coverage.lastScan || scanned > Date.parse(coverage.lastScan))
    ) {
      coverage.lastScan = new Date(scanned).toISOString();
    }
  }
  return coverage;
}

export const OTHER_TYPE = 'other';

interface TypeSlice {
  type: string;
  count: number;
}

// Assets per type, largest first, with the rest folded into one OTHER_TYPE
// slice so a chart never needs more than maxSlices + 1 colors.
export function assetsByType(assets: DataSecurityAsset[], maxSlices = 5): TypeSlice[] {
  const counts = new Map<string, number>();
  for (const asset of assets) counts.set(asset.type, (counts.get(asset.type) ?? 0) + 1);
  const sorted = [...counts.entries()]
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count || a.type.localeCompare(b.type));
  if (sorted.length <= maxSlices) return sorted;
  const other = sorted.slice(maxSlices).reduce((sum, slice) => sum + slice.count, 0);
  return [...sorted.slice(0, maxSlices), { type: OTHER_TYPE, count: other }];
}

export interface RankedAsset extends DataSecurityAsset {
  counts: Record<DataCategory, number>;
  total: number;
}

// Every asset with its sensitive data types counted by category, most first.
export function rankAssets(
  assets: DataSecurityAsset[],
  dataTypes: DataTypeSummary[]
): RankedAsset[] {
  const categoryOf = new Map(dataTypes.map(({ type, category }) => [type, category]));
  return assets
    .map((asset) => {
      const counts = Object.fromEntries(CATEGORIES.map((category) => [category, 0])) as Record<
        DataCategory,
        number
      >;
      for (const dataType of asset.finding?.dataTypes ?? []) {
        const category = categoryOf.get(dataType);
        if (category) counts[category] += 1;
      }
      const total = CATEGORIES.reduce((sum, category) => sum + counts[category], 0);
      return { ...asset, counts, total };
    })
    .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
}

export const SCAN_ENGINE_LABELS: Record<DataScanEngine, string> = {
  macie: 'Macie',
  regex: 'Regex',
  none: 'Not scanned',
  failed: 'Failed',
};

export const SCAN_ERROR_LABELS: Record<DataScanErrorType, string> = {
  throttled: 'Throttled',
  'access-denied': 'Access denied',
  'not-found': 'Not found',
  'invalid-request': 'Invalid request',
  other: 'Error',
};

export interface AssetFilters {
  query: string;
  type: string;
  category: DataCategory | '';
  exposure: 'public' | 'private' | '';
  scannedBy: DataScanEngine | '';
}

export function matchesAsset(asset: RankedAsset, filters: AssetFilters): boolean {
  const query = filters.query.trim().toLowerCase();
  return (
    (!query ||
      [asset.name, asset.id, asset.accountId].some((value) =>
        value.toLowerCase().includes(query)
      )) &&
    (!filters.type || asset.type === filters.type) &&
    (!filters.category || asset.counts[filters.category] > 0) &&
    (!filters.exposure || asset.isPublic === (filters.exposure === 'public')) &&
    (!filters.scannedBy || asset.scannedBy === filters.scannedBy)
  );
}

const REGULATED: readonly DataCategory[] = ['pci', 'financial', 'pii', 'phi'];

// Plain next steps for one data asset, most urgent first.
export function dataFixSteps({ asset, dataTypes, stale, tagGap }: DataAssetDetail): string[] {
  const steps: string[] = [];
  const bucket = asset.type === 'S3Bucket';
  const has = (type: string) => dataTypes.some((entry) => entry.type === type);
  const categories = new Set(dataTypes.map((entry) => entry.category));
  if (categories.has('secrets')) {
    steps.push(
      bucket
        ? 'Remove the credentials from the objects, including older object versions, and rotate them: anyone who could read the bucket may have copied them.'
        : "Move the credentials out of the function's environment variables into Secrets Manager, read them at run time, and rotate them: anyone who could read the function's configuration may have copied them."
    );
  }
  if (has('pickled_model')) {
    steps.push(
      'Load these model files only from trusted sources, or convert them to safetensors: pickle-based checkpoints run code when loaded.'
    );
  }
  if (has('llm_conversation')) {
    steps.push(
      'Confirm customer prompts and completions are meant to be stored here, and that access and retention follow the customer data policy.'
    );
  }
  if (REGULATED.some((category) => categories.has(category))) {
    steps.push(
      bucket
        ? 'Confirm the personal, card, bank or health data is expected here. If not, delete it; otherwise restrict access and set a lifecycle rule for retention.'
        : "Confirm the personal data in the function's configuration is expected here; if not, remove it."
    );
  }
  if (asset.isPublic) {
    steps.push(
      bucket
        ? 'Turn on S3 Block Public Access for the bucket.'
        : "Remove public access from the function's URL or resource policy."
    );
  }
  if (bucket && asset.encrypted === false) {
    steps.push('Turn on default encryption, ideally with a customer managed KMS key.');
  }
  const found = asset.finding?.classification;
  if (found && tagGap === 'untagged') {
    steps.push(
      `Tag it data_classification=${found} so access rules and alerts treat it as sensitive.`
    );
  } else if (found && tagGap === 'under-classified') {
    steps.push(`Raise its data_classification tag to ${found} to match what was found.`);
  }
  if (stale) {
    steps.push(
      'Check the scanner still covers it: recent scans did not refresh this finding, so the data may have changed.'
    );
  }
  return steps;
}
