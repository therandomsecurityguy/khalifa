import type { SecretReader, SecretReaderGrant } from '@/types';

export const SCOPE_LABEL: Record<SecretReaderGrant['scope'], string> = {
  secret: 'This secret',
  pattern: 'Matching pattern',
  all: 'All resources',
  'not-resource': 'All but listed',
};

export const POLICY_KIND: Record<SecretReaderGrant['policyKind'], string> = {
  inline: 'Inline',
  managed: 'Customer managed',
  'aws-managed': 'AWS managed',
};

export const TYPE_LABEL: Record<SecretReader['type'], string> = {
  role: 'IAM role',
  user: 'IAM user',
  group: 'IAM group',
};
