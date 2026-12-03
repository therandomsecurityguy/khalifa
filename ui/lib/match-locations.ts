import { dataTypeLabel } from '@/lib/data-security';

export interface MatchLocation {
  /** S3 object key or Lambda environment variable name. */
  ref: string;
  dataTypes: string[];
  count: number;
  macieFindingId?: string;
  /** AWS console link to the object or function; absent when it cannot be built safely. */
  href?: string;
}

export interface FindingLocations {
  resourceArn: string;
  kind: 'object' | 'variable';
  locations: MatchLocation[];
}

const MAX_LOCATIONS = 10;
const MAX_REF_LENGTH = 1024;
// The scanner drops these too; checked again because the property is untrusted here.
const UNSAFE_REF = /[\p{Cc}‎‏‪-‮⁦-⁩]/u;
const BUCKET = /^arn:aws:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$/;
const FUNCTION = /^arn:aws:lambda:([a-z]{2}(?:-[a-z]+)+-\d):\d{12}:function:([A-Za-z0-9_-]{1,64})$/;
const MACIE_FINDING_ID = /^[A-Za-z0-9-]{1,128}$/;

function parse(raw: unknown): Array<Omit<MatchLocation, 'href'>> {
  if (typeof raw !== 'string') return [];
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(value)) return [];
  return value.slice(0, MAX_LOCATIONS).flatMap((entry) => {
    const { ref, piiTypes, count, findingId } = (entry ?? {}) as Record<string, unknown>;
    if (typeof ref !== 'string' || !ref || ref.length > MAX_REF_LENGTH || UNSAFE_REF.test(ref)) {
      return [];
    }
    if (!Number.isSafeInteger(count) || (count as number) < 1) return [];
    const types = Array.isArray(piiTypes)
      ? piiTypes.filter((type): type is string => typeof type === 'string').map(dataTypeLabel)
      : [];
    return [
      {
        ref,
        dataTypes: types,
        count: count as number,
        ...(typeof findingId === 'string' && MACIE_FINDING_ID.test(findingId)
          ? { macieFindingId: findingId }
          : {}),
      },
    ];
  });
}

// Where one asset's matches are, from its finding's stored locations, with
// console links built only from validated ARN parts; stored strings never
// become a URL on their own.
export function assetLocations(resourceArn: string, raw: unknown): FindingLocations | null {
  const locations = parse(raw);
  if (locations.length === 0) return null;

  const bucket = BUCKET.exec(resourceArn);
  if (bucket) {
    return {
      resourceArn,
      kind: 'object',
      locations: locations.map((location) => ({
        ...location,
        href: `https://s3.console.aws.amazon.com/s3/object/${bucket[1]}?prefix=${encodeURIComponent(
          location.ref
        )}`,
      })),
    };
  }

  const fn = FUNCTION.exec(resourceArn);
  if (fn) {
    const [, region, name] = fn;
    const href = `https://${region}.console.aws.amazon.com/lambda/home?region=${region}#/functions/${name}?tab=configure`;
    return {
      resourceArn,
      kind: 'variable',
      locations: locations.map((location) => ({ ...location, href })),
    };
  }
  return null;
}
