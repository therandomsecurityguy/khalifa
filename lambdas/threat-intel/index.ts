import { ThreatIndicatorStore } from '@khalifa/risk-engine';
import { Logger } from '../shared/types';
import {
  DEFAULT_THREAT_INTEL_FEED_URL,
  MAX_FEED_BYTES,
  parseThreatIntelFeed,
  THREAT_INTEL_TTL_DAYS,
} from './src/feed';

// Scheduled IP threat-intel import (tier-2 feed). Fetches the configured feed
// (the Feodo Tracker C2 blocklist by default), validates it fail-closed, and
// writes it to the same ThreatIndicators store the operator lists use, with a
// TTL so a feed that stops being refreshed drains itself.
const logger = new Logger('threat-intel');

const FETCH_TIMEOUT_MS = 30_000;

// The invocation event carries no feed override by design: an event is
// caller-controlled, and fetching a caller-supplied URL server-side is an
// SSRF primitive. The URL is deployment configuration (THREAT_INTEL_FEED_URL).
export type ThreatIntelEvent = Record<string, unknown>;

export interface ThreatIntelResult {
  source: string;
  indicators: number;
  written: number;
}

interface ThreatIntelDependencies {
  fetchFeed?: (url: string) => Promise<unknown>;
  store?: ThreatIndicatorStore;
  now?: () => Date;
}

async function fetchFeed(url: string): Promise<unknown> {
  const response = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!response.ok) {
    throw new Error(`Threat-intel feed responded HTTP ${response.status}`);
  }
  const body = await response.text();
  if (body.length > MAX_FEED_BYTES) {
    throw new Error(`Threat-intel feed exceeded ${MAX_FEED_BYTES} bytes`);
  }
  return JSON.parse(body);
}

export async function runThreatIntel(
  _event: ThreatIntelEvent = {},
  dependencyOverrides: Partial<ThreatIntelDependencies> = {},
  environment: NodeJS.ProcessEnv = process.env
): Promise<ThreatIntelResult> {
  const feedUrl = environment.THREAT_INTEL_FEED_URL?.trim() || DEFAULT_THREAT_INTEL_FEED_URL;
  const tableName = environment.THREAT_INDICATORS_TABLE || 'ThreatIndicators';
  const fetchFeedImpl = dependencyOverrides.fetchFeed ?? fetchFeed;
  const store = dependencyOverrides.store ?? new ThreatIndicatorStore(tableName);
  const now = dependencyOverrides.now ?? (() => new Date());

  const source = sourceOf(feedUrl);
  const indicators = parseThreatIntelFeed(await fetchFeedImpl(feedUrl), source);
  logger.info(`Threat-intel feed holds ${indicators.length} indicators`);
  const written = await store.put(indicators, THREAT_INTEL_TTL_DAYS, now());
  logger.info('Threat-intel import complete', { source, written });
  return { source, indicators: indicators.length, written };
}

function sourceOf(feedUrl: string): string {
  // "feodo-tracker" for the default abuse.ch host; the host name otherwise.
  try {
    const host = new URL(feedUrl).hostname;
    return host.endsWith('abuse.ch') ? 'feodo-tracker' : host;
  } catch {
    return 'unknown';
  }
}

export const handler = (event: ThreatIntelEvent = {}): Promise<ThreatIntelResult> =>
  runThreatIntel(event, {}, process.env);
