// The sensitive data types the DSPM scanner reports, shared by the scanner
// (what it may write, which types count as secrets) and the API (the only
// types it returns). A type missing here is never written or shown.
//
// Only types the scanner can actually emit are listed. The production fork
// carries a much larger catalogue (cloud, developer, financial, health and AI
// prompt identifiers) with its own detector patterns; porting that detector is
// a separate slice, and until then a type absent here is never claimed.
export type DataCategory = 'secrets' | 'prompts' | 'ai' | 'pci' | 'financial' | 'pii' | 'phi';
export type DataFramework = 'PCI DSS' | 'GDPR' | 'CCPA' | 'GLBA' | 'HIPAA';

export interface DataTypeInfo {
  category: DataCategory;
  sensitivity: 'high' | 'medium';
  frameworks: readonly DataFramework[];
}

const SECRET = { category: 'secrets', frameworks: [] } as const;
const CARD = { category: 'pci', frameworks: ['PCI DSS'] } as const;
const PERSONAL = { category: 'pii', frameworks: ['GDPR', 'CCPA'] } as const;

export const DATA_TYPES = {
  aws_access_key: { ...SECRET, sensitivity: 'high' },
  aws_secret_key: { ...SECRET, sensitivity: 'high' },
  gcp_service_account: { ...SECRET, sensitivity: 'high' },
  private_key: { ...SECRET, sensitivity: 'high' },
  github_token: { ...SECRET, sensitivity: 'high' },
  slack_token: { ...SECRET, sensitivity: 'high' },
  stripe_key: { ...SECRET, sensitivity: 'high' },
  jwt: { ...SECRET, sensitivity: 'medium' },
  high_entropy_secret: { ...SECRET, sensitivity: 'medium' },

  credit_card: { ...CARD, sensitivity: 'high' },

  ssn: { ...PERSONAL, sensitivity: 'high' },
  email: { ...PERSONAL, sensitivity: 'medium' },
  phone: { ...PERSONAL, sensitivity: 'medium' },
} as const satisfies Record<string, DataTypeInfo>;

export type DataType = keyof typeof DATA_TYPES;

export function isDataType(value: string): value is DataType {
  return Object.prototype.hasOwnProperty.call(DATA_TYPES, value);
}
