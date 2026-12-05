// The sensitive data types the DSPM scanner reports, shared by the scanner
// (what it may write, which types count as secrets) and the API (the only
// types it returns). A type missing here is never written or shown. Every
// listed type has an emitter — the regex classifier or the sampler's
// model-file detection — pinned by the scanner's catalogue test.
export type DataCategory = 'secrets' | 'prompts' | 'ai' | 'pci' | 'financial' | 'pii' | 'phi';
export type DataFramework = 'PCI DSS' | 'GDPR' | 'CCPA' | 'GLBA' | 'HIPAA';

export interface DataTypeInfo {
  category: DataCategory;
  sensitivity: 'high' | 'medium';
  frameworks: readonly DataFramework[];
}

const SECRET = { category: 'secrets', frameworks: [] } as const;
const AI_ASSET = { category: 'ai', frameworks: [] } as const;
const CARD = { category: 'pci', frameworks: ['PCI DSS'] } as const;
const BANK = { category: 'financial', frameworks: ['GLBA', 'GDPR', 'CCPA'] } as const;
const PERSONAL = { category: 'pii', frameworks: ['GDPR', 'CCPA'] } as const;
const HEALTH = { category: 'phi', frameworks: ['HIPAA', 'GDPR'] } as const;

export const DATA_TYPES = {
  aws_access_key: { ...SECRET, sensitivity: 'high' },
  aws_secret_key: { ...SECRET, sensitivity: 'high' },
  gcp_service_account: { ...SECRET, sensitivity: 'high' },
  gcp_api_key: { ...SECRET, sensitivity: 'high' },
  private_key: { ...SECRET, sensitivity: 'high' },
  github_token: { ...SECRET, sensitivity: 'high' },
  slack_token: { ...SECRET, sensitivity: 'high' },
  stripe_key: { ...SECRET, sensitivity: 'high' },
  http_basic_auth: { ...SECRET, sensitivity: 'high' },
  jwt: { ...SECRET, sensitivity: 'medium' },
  high_entropy_secret: { ...SECRET, sensitivity: 'medium' },
  huggingface_token: { ...SECRET, sensitivity: 'high' },
  wandb_api_key: { ...SECRET, sensitivity: 'high' },
  openai_api_key: { ...SECRET, sensitivity: 'high' },
  anthropic_api_key: { ...SECRET, sensitivity: 'high' },
  ai_service_key: { ...SECRET, sensitivity: 'high' },
  cloudflare_api_token: { ...SECRET, sensitivity: 'high' },
  vault_token: { ...SECRET, sensitivity: 'high' },
  terraform_cloud_token: { ...SECRET, sensitivity: 'high' },
  onepassword_token: { ...SECRET, sensitivity: 'high' },
  datadog_api_key: { ...SECRET, sensitivity: 'high' },
  sentry_token: { ...SECRET, sensitivity: 'high' },
  grafana_token: { ...SECRET, sensitivity: 'high' },
  saas_api_token: { ...SECRET, sensitivity: 'high' },
  okta_api_token: { ...SECRET, sensitivity: 'high' },
  database_credentials: { ...SECRET, sensitivity: 'high' },
  kubeconfig_credentials: { ...SECRET, sensitivity: 'high' },
  azure_storage_key: { ...SECRET, sensitivity: 'high' },
  databricks_token: { ...SECRET, sensitivity: 'high' },
  gitlab_token: { ...SECRET, sensitivity: 'high' },
  package_registry_token: { ...SECRET, sensitivity: 'high' },
  slack_webhook: { ...SECRET, sensitivity: 'medium' },

  // Prompts and completions are customer content and may carry personal data.
  llm_conversation: { category: 'prompts', sensitivity: 'high', frameworks: ['GDPR', 'CCPA'] },
  embeddings: { ...AI_ASSET, sensitivity: 'medium' },
  model_weights: { ...AI_ASSET, sensitivity: 'medium' },
  // Pickle-based checkpoints run code when loaded, so they are high whatever they hold.
  pickled_model: { ...AI_ASSET, sensitivity: 'high' },

  credit_card: { ...CARD, sensitivity: 'high' },
  card_magnetic_stripe: { ...CARD, sensitivity: 'high' },
  card_security_code: { ...CARD, sensitivity: 'high' },
  card_expiration: { ...CARD, sensitivity: 'medium' },

  bank_account: { ...BANK, sensitivity: 'high' },

  ssn: { ...PERSONAL, sensitivity: 'high' },
  national_id: { ...PERSONAL, sensitivity: 'high' },
  tax_id: { ...PERSONAL, sensitivity: 'high' },
  passport_number: { ...PERSONAL, sensitivity: 'high' },
  drivers_license: { ...PERSONAL, sensitivity: 'high' },
  date_of_birth: { ...PERSONAL, sensitivity: 'medium' },
  full_name: { ...PERSONAL, sensitivity: 'medium' },
  address: { ...PERSONAL, sensitivity: 'medium' },
  email: { ...PERSONAL, sensitivity: 'medium' },
  phone: { ...PERSONAL, sensitivity: 'medium' },
  gps_coordinates: { ...PERSONAL, sensitivity: 'medium' },
  vehicle_id: { ...PERSONAL, sensitivity: 'medium' },
  http_cookie: { ...PERSONAL, sensitivity: 'medium' },

  health_insurance_number: { ...HEALTH, sensitivity: 'high' },
  medicare_id: { ...HEALTH, sensitivity: 'high' },
  dea_number: { ...HEALTH, sensitivity: 'high' },
  npi_number: { ...HEALTH, sensitivity: 'medium' },
  drug_code: { ...HEALTH, sensitivity: 'medium' },
  procedure_code: { ...HEALTH, sensitivity: 'medium' },
  medical_device_id: { ...HEALTH, sensitivity: 'medium' },
} as const satisfies Record<string, DataTypeInfo>;

export type DataType = keyof typeof DATA_TYPES;

export function isDataType(value: string): value is DataType {
  return Object.prototype.hasOwnProperty.call(DATA_TYPES, value);
}
