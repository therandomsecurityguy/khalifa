import { isIpv4, parseThreatIntelFeed, THREAT_INTEL_TTL_DAYS } from './feed';

const FEED = [
  { ip_address: '50.16.16.211', port: 443, malware: 'QakBot' },
  { ip_address: '50.16.16.211' },
  { ip_address: 'not-an-ip' },
  { ip_address: '999.1.1.1' },
  'garbage',
  { nothing: true },
];

describe('parseThreatIntelFeed', () => {
  it('keeps unique valid IPv4 indicators and drops everything else', () => {
    expect(parseThreatIntelFeed(FEED, 'feodo-tracker')).toEqual([
      { type: 'ip', value: '50.16.16.211', source: 'feodo-tracker' },
    ]);
  });

  it('refuses an empty or malformed feed instead of converging the store', () => {
    expect(() => parseThreatIntelFeed([], 'x')).toThrow('no usable IPv4 indicators');
    expect(() => parseThreatIntelFeed({}, 'x')).toThrow('must be a JSON array');
    expect(() => parseThreatIntelFeed(null, 'x')).toThrow('must be a JSON array');
  });

  it('validates IPv4 strictly', () => {
    expect(isIpv4('10.0.0.1')).toBe(true);
    expect(isIpv4('255.255.255.255')).toBe(true);
    expect(isIpv4('256.1.1.1')).toBe(false);
    expect(isIpv4('01.1.1.1')).toBe(false);
    expect(isIpv4('10.0.0')).toBe(false);
  });

  it('keeps the TTL bounded so stale indicators drain themselves', () => {
    expect(THREAT_INTEL_TTL_DAYS).toBe(45);
  });
});
