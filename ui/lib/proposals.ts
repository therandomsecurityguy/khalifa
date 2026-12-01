import { TONES } from '@/components/ui';
import type { ResponseAction, ResponseProposalStatus } from '@/types';

// Display-only maps for the proposal surfaces; the server owns validation and
// the status derivation (proposed/approved past expiry read as `expired`).
export const RESPONSE_ACTION_LABELS: Record<ResponseAction, string> = {
  'notify-owners': 'Notify owners',
  'draft-remediation-pr': 'Draft remediation PR',
  'deactivate-iam-access-key': 'Deactivate IAM access key',
  'revoke-role-sessions': 'Revoke role sessions',
  'remove-security-group-ingress': 'Remove security-group ingress rule',
  'apply-s3-public-access-block': 'Apply S3 Public Access Block',
};

export const PROPOSAL_STATUS_TONES: Record<ResponseProposalStatus, string> = {
  proposed: TONES.accent,
  approved: TONES.success,
  denied: TONES.danger,
  expired: TONES.neutral,
  executing: TONES.accent,
  succeeded: TONES.success,
  failed: TONES.danger,
};

export const RESPONSE_ACTIONS: ResponseAction[] = [
  'notify-owners',
  'draft-remediation-pr',
  'deactivate-iam-access-key',
  'revoke-role-sessions',
  'remove-security-group-ingress',
  'apply-s3-public-access-block',
];
