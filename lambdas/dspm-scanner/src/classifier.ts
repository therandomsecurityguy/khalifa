export type PiiType =
  | 'aws_access_key'
  | 'aws_secret_key'
  | 'gcp_service_account'
  | 'private_key'
  | 'jwt'
  | 'credit_card'
  | 'high_entropy_secret'
  | 'github_token'
  | 'slack_token'
  | 'stripe_key'
  | 'email'
  | 'phone'
  | 'ssn';

export interface ClassificationMatch {
  piiType: PiiType;
  count: number;
  confidence: number;
}

export interface ClassificationResult {
  piiTypes: PiiType[];
  secretCount: number;
  matches: ClassificationMatch[];
  sampleSize: number;
  skippedKms: number;
  confidence: number;
  scannedAt: string;
  classifier: string;
  /** Where the matches were seen (object keys, environment variable names). */
  locations?: MatchLocation[];
}

/**
 * One place a match was seen. `ref` is a bucket object key or an environment
 * variable name — never the matched value.
 */
export interface MatchLocation {
  ref: string;
  piiTypes: PiiType[];
  count: number;
  findingId?: string;
}

const MAX_LOCATIONS = 10;
// S3 caps keys at 1024 bytes; anything longer is not a real key.
const MAX_REF_BYTES = 1024;
// Keys come from whoever wrote the object: drop control and bidi-override
// characters that could disguise a name where it is shown.
const UNSAFE_REF = /[\p{Cc}\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;

export function matchLocation(
  ref: string,
  matches: ClassificationMatch[],
  findingId?: string
): MatchLocation | null {
  if (matches.length === 0 || !ref || UNSAFE_REF.test(ref)) return null;
  if (Buffer.byteLength(ref, 'utf8') > MAX_REF_BYTES) return null;
  return {
    ref,
    piiTypes: [...new Set(matches.map((match) => match.piiType))],
    count: matches.reduce((sum, match) => sum + match.count, 0),
    ...(findingId ? { findingId } : {}),
  };
}

// The locations with the most matches, so a finding stays small.
export function topLocations(locations: Array<MatchLocation | null>): MatchLocation[] {
  return locations
    .filter((location): location is MatchLocation => location !== null)
    .sort((a, b) => b.count - a.count || a.ref.localeCompare(b.ref))
    .slice(0, MAX_LOCATIONS);
}

export interface Classifier {
  readonly name: string;
  classify(content: string): Promise<ClassificationMatch[]>;
}

export type DataClassification = 'public' | 'internal' | 'restricted' | 'secret';

export function promoteClassification(result: ClassificationResult): {
  classification: DataClassification;
  confidence: number;
} {
  const hasSecret =
    result.piiTypes.includes('private_key') ||
    result.piiTypes.includes('aws_secret_key') ||
    result.piiTypes.includes('gcp_service_account') ||
    result.piiTypes.includes('high_entropy_secret') ||
    result.piiTypes.includes('github_token') ||
    result.piiTypes.includes('slack_token') ||
    result.piiTypes.includes('stripe_key');
  const hasRestricted =
    result.piiTypes.includes('aws_access_key') ||
    result.piiTypes.includes('jwt') ||
    result.piiTypes.includes('credit_card') ||
    result.piiTypes.includes('ssn');
  const hasPii = result.piiTypes.includes('email') || result.piiTypes.includes('phone');

  if (hasSecret || result.secretCount > 0) {
    return { classification: 'secret', confidence: result.confidence };
  }
  if (hasRestricted) {
    return { classification: 'restricted', confidence: result.confidence };
  }
  if (hasPii) {
    return { classification: 'restricted', confidence: result.confidence * 0.8 };
  }
  return { classification: 'internal', confidence: result.confidence * 0.5 };
}
