import { SECURITY_HUB_CIS_V3_REQUIREMENT } from './securityhub-cis-v3';

/**
 * Accepted CIS exceptions: a Security Hub control failing on one resource on
 * purpose (e.g. a database that must stay reachable from a partner). Each is
 * reviewed in the deployment values, names an owner and an approver, and
 * expires: at most MAX_EXCEPTION_DAYS after approval, so every exception is
 * looked at again. An expired exception is ignored, so the finding fails again.
 *
 * An exception changes what is published, never the comparison with Khalifa:
 * the finding is still a real failure, accepted.
 */
export interface ComplianceException {
  id: string;
  /** Security Hub control id, e.g. RDS.2. */
  control: string;
  /** The finding's resource id exactly as Security Hub reports it (usually an ARN). */
  resource: string;
  reason: string;
  owner: string;
  approvedBy: string;
  /** YYYY-MM-DD */
  approvedOn: string;
  /** YYYY-MM-DD. Not active from the start of this day (UTC). */
  expiresOn: string;
}

export const MAX_EXCEPTION_DAYS = 365;
export const EXPIRING_SOON_DAYS = 14;

const DAY_MS = 24 * 60 * 60 * 1000;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const FIELDS = [
  'id',
  'control',
  'resource',
  'reason',
  'owner',
  'approvedBy',
  'approvedOn',
  'expiresOn',
] as const;

const exceptionKey = (control: string, resource: string) => `${control}|${resource}`;

function day(value: string, field: string, id: string): number {
  const ms = DATE.test(value) ? Date.parse(`${value}T00:00:00.000Z`) : NaN;
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 10) !== value) {
    throw new Error(`exception ${id}: ${field} must be a date (YYYY-MM-DD)`);
  }
  return ms;
}

/** Parses and validates RECONCILIATION_EXCEPTIONS. Any invalid entry throws. */
export function parseExceptions(json: string | undefined): ComplianceException[] {
  if (!json?.trim()) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('RECONCILIATION_EXCEPTIONS is not valid JSON');
  }
  if (!Array.isArray(parsed)) throw new Error('RECONCILIATION_EXCEPTIONS must be a JSON array');
  const ids = new Set<string>();
  const keys = new Set<string>();
  return parsed.map((entry, index) => {
    if (!entry || typeof entry !== 'object') {
      throw new Error(`exception #${index + 1} is not an object`);
    }
    const record = entry as Record<string, unknown>;
    const id =
      typeof record.id === 'string' && record.id.trim() ? record.id.trim() : `#${index + 1}`;
    for (const field of FIELDS) {
      if (typeof record[field] !== 'string' || !(record[field] as string).trim()) {
        throw new Error(`exception ${id}: ${field} is required`);
      }
    }
    const exception = Object.fromEntries(
      FIELDS.map((field) => [field, (record[field] as string).trim()])
    ) as unknown as ComplianceException;
    if (!SECURITY_HUB_CIS_V3_REQUIREMENT[exception.control]) {
      throw new Error(`exception ${id}: ${exception.control} is not a CIS v3.0.0 control`);
    }
    const approved = day(exception.approvedOn, 'approvedOn', id);
    const expires = day(exception.expiresOn, 'expiresOn', id);
    if (expires <= approved) throw new Error(`exception ${id}: expiresOn must follow approvedOn`);
    if (expires - approved > MAX_EXCEPTION_DAYS * DAY_MS) {
      throw new Error(`exception ${id}: lasts more than ${MAX_EXCEPTION_DAYS} days`);
    }
    if (ids.has(exception.id)) throw new Error(`exception ${id}: duplicate id`);
    const key = exceptionKey(exception.control, exception.resource);
    if (keys.has(key)) throw new Error(`exception ${id}: duplicates another exception's resource`);
    ids.add(exception.id);
    keys.add(key);
    return exception;
  });
}

export type ExceptionState = 'ACTIVE' | 'EXPIRING_SOON' | 'EXPIRED' | 'UNUSED';

/** One exception's state in a reconciliation run. */
export interface ExceptionStatus {
  id: string;
  control: string;
  requirement: string;
  resource: string;
  owner: string;
  expiresOn: string;
  /**
   * EXPIRED: past expiresOn, so its finding fails again. UNUSED: active but no
   * failing finding matched (fixed or deleted): remove it. EXPIRING_SOON: within
   * EXPIRING_SOON_DAYS of expiry.
   */
  state: ExceptionState;
  /** Failing findings it excepted this run (0 once expired). */
  matchedFindings: number;
}

export class ExceptionIndex {
  private readonly active = new Map<string, ComplianceException>();
  private readonly expired = new Map<string, ComplianceException>();
  private readonly matched = new Map<string, number>();

  constructor(
    private readonly exceptions: readonly ComplianceException[],
    private readonly now: Date
  ) {
    for (const e of exceptions) {
      const live = now.getTime() < Date.parse(`${e.expiresOn}T00:00:00.000Z`);
      (live ? this.active : this.expired).set(exceptionKey(e.control, e.resource), e);
    }
  }

  /** The active exception for a failing finding, counted as matched. */
  match(control: string, resource: string | undefined): ComplianceException | undefined {
    if (!resource) return undefined;
    const exception = this.active.get(exceptionKey(control, resource));
    if (exception) this.matched.set(exception.id, (this.matched.get(exception.id) ?? 0) + 1);
    return exception;
  }

  /** The expired exception that used to cover this finding, if any. */
  expiredFor(control: string, resource: string | undefined): ComplianceException | undefined {
    return resource ? this.expired.get(exceptionKey(control, resource)) : undefined;
  }

  statuses(): ExceptionStatus[] {
    const soon = this.now.getTime() + EXPIRING_SOON_DAYS * DAY_MS;
    return this.exceptions.map((e) => {
      const matchedFindings = this.matched.get(e.id) ?? 0;
      const expires = Date.parse(`${e.expiresOn}T00:00:00.000Z`);
      const state: ExceptionState =
        expires <= this.now.getTime()
          ? 'EXPIRED'
          : matchedFindings === 0
            ? 'UNUSED'
            : expires <= soon
              ? 'EXPIRING_SOON'
              : 'ACTIVE';
      return {
        id: e.id,
        control: e.control,
        requirement: SECURITY_HUB_CIS_V3_REQUIREMENT[e.control],
        resource: e.resource,
        owner: e.owner,
        expiresOn: e.expiresOn,
        state,
        matchedFindings,
      };
    });
  }
}
