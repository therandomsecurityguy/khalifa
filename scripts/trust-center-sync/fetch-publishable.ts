import { MAPPED_PUBLISHED_FRAMEWORKS } from './types';
import type {
  PublishableMappedRequirement,
  PublishableResponse,
  PublishableRequirement,
  PublishableStatus,
  PublishableSubprocessor,
  PublishedFramework,
} from './types';

export const PUBLISHABLE_PATH = '/compliance/reconciliation/publishable';
const DEFAULT_TIMEOUT_MS = 15_000;

export interface FetchPublishableOptions {
  apiUrl: string;
  clientId: string;
  clientSecret: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

/**
 * Reads the sanitized publishable endpoint through Cloudflare Access. The
 * service token headers are exchanged by the Access proxy for the
 * cf-access-jwt-assertion the API verifies; the client id must equal the
 * API's reconciliation.trustCenterSyncClientId.
 */
export async function fetchPublishable(
  options: FetchPublishableOptions
): Promise<PublishableResponse> {
  const apiUrl = options.apiUrl.trim().replace(/\/+$/, '');
  if (!apiUrl) throw new Error('KHALIFA_API_URL is required');
  if (!options.clientId.trim()) throw new Error('CF_ACCESS_CLIENT_ID is required');
  if (!options.clientSecret.trim()) throw new Error('CF_ACCESS_CLIENT_SECRET is required');

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let body: unknown;
  try {
    const response = await fetchImpl(`${apiUrl}${PUBLISHABLE_PATH}`, {
      headers: {
        accept: 'application/json',
        'CF-Access-Client-Id': options.clientId,
        'CF-Access-Client-Secret': options.clientSecret,
      },
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`publishable endpoint returned HTTP ${response.status}`);
    }
    body = await response.json();
  } catch (error) {
    if (controller.signal.aborted) {
      throw new Error(`publishable endpoint timed out after ${timeoutMs}ms`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }

  return parsePublishableResponse(body);
}

const STATUSES: PublishableStatus[] = ['PASS', 'FAIL', 'EXCEPTION'];

/** Strictly re-projects the payload onto the fields that may leave Khalifa. */
export function parsePublishableResponse(body: unknown): PublishableResponse {
  if (!body || typeof body !== 'object') {
    throw new Error('publishable endpoint returned a non-object payload');
  }
  const record = body as Record<string, unknown>;
  const status = record.status;
  if (status !== 'OK' && status !== 'STALE' && status !== 'MISSING') {
    throw new Error(`publishable endpoint returned an unknown status: ${String(status)}`);
  }
  const rawGeneratedAt = record.generatedAt;
  let generatedAt: string | null = null;
  if (typeof rawGeneratedAt === 'string' && rawGeneratedAt) {
    if (!Number.isFinite(Date.parse(rawGeneratedAt))) {
      throw new Error('publishable endpoint returned a non-timestamp generatedAt');
    }
    generatedAt = rawGeneratedAt;
  }
  if (!Array.isArray(record.requirements)) {
    throw new Error('publishable endpoint payload has no requirements array');
  }

  const requirements: PublishableRequirement[] = record.requirements.map((entry, index) => {
    if (!entry || typeof entry !== 'object') {
      throw new Error(`requirement ${index} is not an object`);
    }
    const item = entry as Record<string, unknown>;
    const requirement = textField(item, 'requirement', index);
    const title = textField(item, 'title', index);
    const section = textField(item, 'section', index);
    const itemStatus = item.status;
    if (!STATUSES.includes(itemStatus as PublishableStatus)) {
      throw new Error(`requirement ${requirement} has an unknown status: ${String(itemStatus)}`);
    }
    return { requirement, title, section, status: itemStatus as PublishableStatus };
  });

  const rawMapped = record.mappedFrameworks ?? [];
  if (!Array.isArray(rawMapped)) {
    throw new Error('publishable endpoint payload has a malformed mappedFrameworks');
  }
  const mappedFrameworks: PublishableMappedRequirement[] = rawMapped.map((entry, index) => {
    if (!entry || typeof entry !== 'object') {
      throw new Error(`mapped requirement ${index} is not an object`);
    }
    const item = entry as Record<string, unknown>;
    const framework = item.framework;
    if (!MAPPED_PUBLISHED_FRAMEWORKS.includes(framework as never)) {
      throw new Error(`mapped requirement ${index} has an unknown framework: ${String(framework)}`);
    }
    const requirement = textField(item, 'requirement', index);
    const title = textField(item, 'title', index);
    const section = textField(item, 'section', index);
    const itemStatus = item.status;
    if (!STATUSES.includes(itemStatus as PublishableStatus)) {
      throw new Error(`requirement ${requirement} has an unknown status: ${String(itemStatus)}`);
    }
    return {
      framework: framework as PublishedFramework,
      requirement,
      title,
      section,
      status: itemStatus as PublishableStatus,
    } as PublishableMappedRequirement;
  });

  let maxAgeHours: number | undefined;
  if (record.maxAgeHours !== undefined) {
    if (!Number.isSafeInteger(record.maxAgeHours) || (record.maxAgeHours as number) < 1) {
      throw new Error('publishable endpoint returned an invalid maxAgeHours');
    }
    maxAgeHours = record.maxAgeHours as number;
  }

  let subprocessors: PublishableSubprocessor[] | undefined;
  if (record.subprocessors !== undefined) {
    if (!Array.isArray(record.subprocessors)) {
      throw new Error('publishable endpoint payload has a malformed subprocessors list');
    }
    subprocessors = record.subprocessors.map((entry, index) => {
      if (!entry || typeof entry !== 'object') {
        throw new Error(`subprocessor ${index} is not an object`);
      }
      const item = entry as Record<string, unknown>;
      const name = subprocessorField(item, 'name', index);
      const purpose = subprocessorField(item, 'purpose', index);
      const location = subprocessorField(item, 'location', index);
      let dpaUrl: string | undefined;
      if (item.dpaUrl !== undefined) {
        if (typeof item.dpaUrl !== 'string') {
          throw new Error(`subprocessor ${index} has a non-string dpaUrl`);
        }
        let parsed: URL;
        try {
          parsed = new URL(item.dpaUrl);
        } catch {
          throw new Error(`subprocessor ${index} has an invalid dpaUrl`);
        }
        if (parsed.protocol !== 'https:') {
          throw new Error(`subprocessor ${index} dpaUrl must use https`);
        }
        dpaUrl = item.dpaUrl;
      }
      return { name, purpose, location, ...(dpaUrl ? { dpaUrl } : {}) };
    });
  }

  let subprocessorsLastUpdated: string | undefined;
  if (record.subprocessorsLastUpdated !== undefined) {
    if (
      typeof record.subprocessorsLastUpdated !== 'string' ||
      !Number.isFinite(Date.parse(record.subprocessorsLastUpdated))
    ) {
      throw new Error('publishable endpoint returned an invalid subprocessorsLastUpdated');
    }
    subprocessorsLastUpdated = record.subprocessorsLastUpdated;
  }

  return {
    status,
    generatedAt,
    requirements,
    mappedFrameworks,
    ...(maxAgeHours !== undefined ? { maxAgeHours } : {}),
    ...(subprocessors !== undefined ? { subprocessors } : {}),
    ...(subprocessorsLastUpdated ? { subprocessorsLastUpdated } : {}),
  };
}

function subprocessorField(item: Record<string, unknown>, field: string, index: number): string {
  const value = item[field];
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`subprocessor ${index} is missing ${field}`);
  }
  return value;
}

function textField(item: Record<string, unknown>, field: string, index: number | string): string {
  const value = item[field];
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`requirement ${index} is missing ${field}`);
  }
  return value;
}
