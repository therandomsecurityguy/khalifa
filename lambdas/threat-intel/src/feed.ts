import type { ThreatIndicator } from '@khalifa/risk-engine';

/**
 * Scheduled IP threat-intel import. The default feed is abuse.ch Feodo
 * Tracker's C2 blocklist: known command-and-control addresses, fetched at
 * runtime and never redistributed. The feed URL comes from the deployment's
 * THREAT_INTEL_FEED_URL or this default, never from the invocation event: a
 * caller-supplied URL fetched server-side is an SSRF primitive.
 *
 * The indicators land in the same ThreatIndicators store the operator lists
 * use; the rule runner matches them against the source IPs on attack paths
 * (CloudTrailAnomaly vertices). Feed metadata beyond the address (malware
 * family, port, ASN) is deliberately not stored: nothing reads it, and the
 * store's shape is the match key.
 *
 * Fail-closed: an empty or malformed feed throws and writes nothing, so a bad
 * fetch can never converge the store toward "nothing is known bad".
 */

export const DEFAULT_THREAT_INTEL_FEED_URL =
  'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
export const THREAT_INTEL_TTL_DAYS = 45;
// A response larger than this is not the blocklist we expect; refuse it rather
// than buffering an unbounded body.
export const MAX_FEED_BYTES = 8 * 1024 * 1024;

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isIpv4(value: string): boolean {
  const match = IPV4.exec(value);
  if (!match) return false;
  return match.slice(1).every((octet) => {
    const parsed = Number(octet);
    return parsed >= 0 && parsed <= 255 && String(parsed) === octet;
  });
}

export function parseThreatIntelFeed(payload: unknown, source: string): ThreatIndicator[] {
  if (!Array.isArray(payload)) {
    throw new Error('Threat-intel feed must be a JSON array of indicator objects');
  }
  const seen = new Set<string>();
  const indicators: ThreatIndicator[] = [];
  for (const item of payload) {
    if (!item || typeof item !== 'object') continue;
    const ip = (item as { ip_address?: unknown }).ip_address;
    if (typeof ip !== 'string' || !isIpv4(ip) || seen.has(ip)) continue;
    seen.add(ip);
    indicators.push({ type: 'ip', value: ip, source });
  }
  if (indicators.length === 0) {
    throw new Error(
      'Threat-intel feed has no usable IPv4 indicators; refusing to update the store'
    );
  }
  return indicators;
}
