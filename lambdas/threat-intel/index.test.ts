import type { ThreatIndicatorStore } from '@khalifa/risk-engine';
import { runThreatIntel, type ThreatIntelResult } from './index';
import { THREAT_INTEL_TTL_DAYS } from './src/feed';

const CATALOG = [
  { ip_address: '50.16.16.211', port: 443, status: 'online', malware: 'QakBot' },
  { ip_address: '162.243.103.246', port: 8080, status: 'offline', malware: 'Emotet' },
];

function store(
  put: jest.Mock = jest.fn().mockImplementation(async (items: unknown[]) => items.length)
) {
  return { put } as unknown as ThreatIndicatorStore;
}

describe('threat-intel feed import', () => {
  it('writes each indicator with its source through the shared store', async () => {
    const put = jest.fn().mockImplementation(async (items: unknown[]) => items.length);
    const result = await runThreatIntel(
      {},
      {
        fetchFeed: async () => CATALOG,
        store: store(put),
        now: () => new Date('2026-10-27T02:00:00Z'),
      },
      { THREAT_INDICATORS_TABLE: 'ThreatIndicators' }
    );

    expect(result).toEqual({ source: 'feodo-tracker', indicators: 2, written: 2 });
    expect(put).toHaveBeenCalledWith(
      [
        { type: 'ip', value: '50.16.16.211', source: 'feodo-tracker' },
        { type: 'ip', value: '162.243.103.246', source: 'feodo-tracker' },
      ],
      THREAT_INTEL_TTL_DAYS,
      new Date('2026-10-27T02:00:00Z')
    );
  });

  it('uses the default Feodo feed and writes nothing when the feed fails', async () => {
    const urls: string[] = [];
    const put = jest.fn();

    await expect(
      runThreatIntel(
        {},
        {
          fetchFeed: async (url) => {
            urls.push(url);
            throw new Error('HTTP 503');
          },
          store: store(put),
        },
        {}
      )
    ).rejects.toThrow('HTTP 503');

    expect(urls).toEqual(['https://feodotracker.abuse.ch/downloads/ipblocklist.json']);
    expect(put).not.toHaveBeenCalled();
  });

  it('never takes the feed URL from the event and honors the deployment override', async () => {
    const urls: string[] = [];
    const result: ThreatIntelResult = await runThreatIntel(
      { feedUrl: 'http://169.254.169.254/latest/meta-data/' } as never,
      {
        fetchFeed: async (url) => {
          urls.push(url);
          return CATALOG;
        },
        store: store(),
      },
      { THREAT_INTEL_FEED_URL: 'https://mirror.example/blocklist.json' }
    );

    expect(urls).toEqual(['https://mirror.example/blocklist.json']);
    expect(result.written).toBe(2);
  });

  it('names a non-abuse.ch source by its host', async () => {
    const result: ThreatIntelResult = await runThreatIntel(
      {},
      { fetchFeed: async () => CATALOG, store: store() },
      { THREAT_INTEL_FEED_URL: 'https://intel.internal.example/ips.json' }
    );
    expect(result.source).toBe('intel.internal.example');
  });

  it('writes nothing for an all-invalid feed', async () => {
    const put = jest.fn();
    await expect(
      runThreatIntel(
        {},
        { fetchFeed: async () => [{ ip_address: 'not-an-ip' }], store: store(put) },
        {}
      )
    ).rejects.toThrow('no usable IPv4 indicators');
    expect(put).not.toHaveBeenCalled();
  });
});
