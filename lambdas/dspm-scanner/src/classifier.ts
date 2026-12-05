import { DATA_TYPES, type DataType } from '@khalifa/risk-engine';

// The scanner's PiiType is the shared catalogue: what the API is willing to
// show, the scanner is willing to write.
export type PiiType = DataType;

// An access key ID or a (likely short-lived) JWT alone does not grant access,
// so they make data restricted rather than secret.
const NOT_SECRET: ReadonlySet<PiiType> = new Set(['aws_access_key', 'jwt']);

export function isSecretType(type: PiiType): boolean {
  return DATA_TYPES[type].category === 'secrets' && !NOT_SECRET.has(type);
}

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
  if (result.secretCount > 0 || result.piiTypes.some(isSecretType)) {
    return { classification: 'secret', confidence: result.confidence };
  }
  // Contact details alone (medium-sensitivity personal data) are weaker
  // evidence than identifiers, card, bank or health data.
  const strong = result.piiTypes.some(
    (type) => DATA_TYPES[type].category !== 'pii' || DATA_TYPES[type].sensitivity === 'high'
  );
  if (strong) return { classification: 'restricted', confidence: result.confidence };
  if (result.piiTypes.length > 0) {
    return { classification: 'restricted', confidence: result.confidence * 0.8 };
  }
  return { classification: 'internal', confidence: result.confidence * 0.5 };
}
