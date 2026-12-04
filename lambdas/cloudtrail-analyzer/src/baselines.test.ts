import {
  BASELINE_COLD_START_DAYS,
  baselineWindowBounds,
  buildBaselineItems,
  buildBaselineQueries,
  buildRecentDeniedQuery,
  buildRecentReadsQuery,
  deniedAnomalies,
  parseBaselineActivityRow,
  parseBaselineHourRow,
  parseBaselineIpRow,
  parseBaselineServiceRow,
  parseRecentDeniedRow,
  parseRecentSecretReadRow,
  secretReadAnomalies,
  type PrincipalBaseline,
  type RecentDeniedRow,
  type RecentSecretReadRow,
} from './baselines';
import { ACCESS_DENIED_SPIKE_THRESHOLD } from './baseline';

const DATABASE = 'khalifa_cloudtrail_db';

function baseline(overrides: Partial<PrincipalBaseline> = {}): PrincipalBaseline {
  return {
    principalArn: 'arn:aws:iam::111122223333:role/ci-deployer',
    firstSeen: '2026-06-01T00:00:00Z',
    activeDays: 60,
    events: 10000,
    deniedTotal: 0,
    deniedMeanPerDay: 0,
    deniedStdPerDay: 0,
    ips: [],
    services: [],
    hours: new Array(24).fill(0),
    baselineFrom: '2026-06-01T00:00:00Z',
    baselineTo: '2026-09-03T00:00:00Z',
    updatedAt: '2026-09-10T00:00:00Z',
    ttl: 0,
    ...overrides,
  };
}

const denied = (overrides: Partial<RecentDeniedRow> = {}): RecentDeniedRow => ({
  principalArn: 'arn:aws:iam::111122223333:role/ci-deployer',
  sourceIp: '198.51.100.7',
  eventCount: 25,
  firstSeen: '2026-09-08T03:00:00Z',
  lastSeen: '2026-09-09T03:00:00Z',
  ...overrides,
});

const secretRead = (overrides: Partial<RecentSecretReadRow> = {}): RecentSecretReadRow => ({
  principalArn: 'arn:aws:iam::111122223333:role/ci-deployer',
  sourceIp: '198.51.100.7',
  eventCount: 12,
  firstSeen: '2026-09-10T03:00:00Z',
  lastSeen: '2026-09-10T11:00:00Z',
  ...overrides,
});

describe('baseline queries', () => {
  it('bounds every baseline query to the closed baseline window', () => {
    for (const query of buildBaselineQueries(DATABASE, 90)) {
      expect(query.sql).toContain(`${DATABASE}.cloudtrail_logs`);
      expect(query.sql).toContain(
        "log_date >= date_format(current_date - interval '90' day, '%Y/%m/%d')"
      );
      expect(query.sql).toContain(
        "log_date < date_format(current_date - interval '7' day, '%Y/%m/%d')"
      );
      expect(query.sql).toContain(
        "from_iso8601_timestamp(eventtime) < current_timestamp - interval '7' day"
      );
      expect(query.sql).not.toContain('undefined');
    }
  });

  it('covers IP history, services, hour-of-day and activity in four queries', () => {
    const queries = buildBaselineQueries(DATABASE, 90);
    expect(queries.map((query) => query.id)).toEqual([
      'BASELINE_ACTIVITY',
      'BASELINE_IPS',
      'BASELINE_SERVICES',
      'BASELINE_HOURS',
    ]);
    expect(queries[3].sql).toContain('hour(from_iso8601_timestamp(eventtime))');
  });

  it('reads the recent window without the fixed novelty joins', () => {
    const reads = buildRecentReadsQuery(DATABASE);
    expect(reads.id).toBe('RECENT_SECRET_READS');
    expect(reads.sql).toContain(
      "log_date >= date_format(current_date - interval '7' day, '%Y/%m/%d')"
    );
    // The old fixed margin and the SQL novelty join must not be here any more:
    // the deviations are measured in code against the stored baselines.
    expect(reads.sql).not.toContain("interval '30' day");
    expect(reads.sql).not.toContain('LEFT JOIN');
    expect(reads.sql).toContain("'GetSecretValue', 'BatchGetSecretValue'");

    const denied = buildRecentDeniedQuery(DATABASE);
    expect(denied.id).toBe('RECENT_DENIED');
    expect(denied.sql).toContain("errorcode = 'AccessDenied'");
    expect(denied.sql).toContain(
      "log_date >= date_format(current_date - interval '7' day, '%Y/%m/%d')"
    );
    expect(denied.sql).not.toContain("interval '30' day");
  });

  it('computes the baseline window against the given clock', () => {
    const bounds = baselineWindowBounds(90, new Date('2026-09-10T12:00:00Z'));
    expect(bounds.to).toBe('2026-09-03T12:00:00.000Z');
    expect(bounds.from).toBe('2026-06-12T12:00:00.000Z');
  });
});

describe('baseline row parsing', () => {
  const cells = (values: string[]) => values.map((VarCharValue) => ({ VarCharValue }));

  it('parses each row shape and rejects malformed ones', () => {
    expect(
      parseBaselineActivityRow(cells(['arn:a', '2026-09-01', '2026-09-01T01:00:00Z', '10', '2']), 2)
    ).toMatchObject({ day: '2026-09-01', eventCount: 10, deniedCount: 2 });
    expect(
      parseBaselineIpRow(
        cells(['arn:a', '198.51.100.1', '3', '2026-09-01T01:00:00Z', '2026-09-02T01:00:00Z']),
        2
      )
    ).toMatchObject({ ip: '198.51.100.1', count: 3 });
    expect(
      parseBaselineServiceRow(cells(['arn:a', 's3.amazonaws.com', '3', '2026-09-01T01:00:00Z']), 2)
    ).toMatchObject({ eventSource: 's3.amazonaws.com' });
    expect(parseBaselineHourRow(cells(['arn:a', '3', '7']), 2)).toMatchObject({
      hour: 3,
      count: 7,
    });
    expect(
      parseRecentSecretReadRow(
        cells(['arn:a', '198.51.100.1', '21', '2026-09-08T01:00:00Z', '2026-09-09T01:00:00Z']),
        2
      )
    ).toMatchObject({ eventCount: 21 });
    expect(
      parseRecentDeniedRow(
        cells(['arn:a', '198.51.100.1', '21', '2026-09-08T01:00:00Z', '2026-09-09T01:00:00Z']),
        2
      )
    ).toMatchObject({ eventCount: 21, sourceIp: '198.51.100.1' });

    expect(() =>
      parseBaselineActivityRow(cells(['arn:a', '2026-09-01', '2026-09-01T01:00:00Z', 'x', '0']), 2)
    ).toThrow('event_count must be an integer');
    expect(() =>
      parseBaselineActivityRow(cells(['arn:a', '2026-09-01', '2026-09-01T01:00:00Z', '10', 'x']), 2)
    ).toThrow('denied_count must be an integer');
    expect(() => parseBaselineHourRow(cells(['arn:a', '24', '7']), 2)).toThrow('0-23');
    expect(() => parseBaselineHourRow(cells(['arn:a', '3']), 2)).toThrow('expected 3 columns');
  });
});

describe('buildBaselineItems', () => {
  const window = {
    from: '2026-06-12T00:00:00.000Z',
    to: '2026-09-03T00:00:00.000Z',
    updatedAt: '2026-09-10T00:00:00.000Z',
    ttl: 123,
  };

  it('aggregates activity, IPs, services and hours per principal', () => {
    const items = buildBaselineItems(
      {
        activity: [
          {
            principalArn: 'arn:a',
            day: '2026-09-01',
            firstSeen: '2026-09-01T01:00:00Z',
            eventCount: 10,
            deniedCount: 2,
          },
          {
            principalArn: 'arn:a',
            day: '2026-09-02',
            firstSeen: '2026-09-02T01:00:00Z',
            eventCount: 5,
            deniedCount: 0,
          },
        ],
        ips: [
          {
            principalArn: 'arn:a',
            ip: '198.51.100.1',
            count: 3,
            firstSeen: '2026-09-01T01:00:00Z',
            lastSeen: '2026-09-02T01:00:00Z',
          },
        ],
        services: [
          {
            principalArn: 'arn:a',
            eventSource: 's3.amazonaws.com',
            count: 15,
            firstSeen: '2026-09-01T01:00:00Z',
          },
        ],
        hours: [{ principalArn: 'arn:a', hour: 1, count: 15 }],
      },
      window
    );

    expect(items).toHaveLength(1);
    const item = items[0];
    expect(item).toMatchObject({
      principalArn: 'arn:a',
      activeDays: 2,
      events: 15,
      deniedTotal: 2,
      firstSeen: '2026-09-01T01:00:00Z',
      baselineFrom: window.from,
      baselineTo: window.to,
      ttl: 123,
    });
    // 2 denied over the 83-day window.
    expect(item.deniedMeanPerDay).toBe(0.02);
    expect(item.deniedStdPerDay).toBe(0.22);
    expect(item.ips).toEqual([
      {
        ip: '198.51.100.1',
        count: 3,
        firstSeen: '2026-09-01T01:00:00Z',
        lastSeen: '2026-09-02T01:00:00Z',
      },
    ]);
    expect(item.services).toEqual([
      { source: 's3.amazonaws.com', count: 15, firstSeen: '2026-09-01T01:00:00Z' },
    ]);
    expect(item.hours[1]).toBe(15);
  });
});

// The false-positive harness: historical windows, each with a known answer.
// A benign pattern must not fire; the incident shape must.
describe('deviation false-positive harness over historical windows', () => {
  describe('secret reads are judged against the principal own IP history', () => {
    const established = baseline({
      principalArn: 'arn:aws:iam::111122223333:role/app',
      ips: [
        {
          ip: '10.0.0.1',
          count: 90,
          firstSeen: '2026-06-01T00:00:00Z',
          lastSeen: '2026-09-01T00:00:00Z',
        },
      ],
      hours: new Array(24).fill(1),
      services: [{ source: 's3.amazonaws.com', count: 100, firstSeen: '2026-06-01T00:00:00Z' }],
    });

    it('does not flag a known IP, even at an unusual hour', () => {
      const anomalies = secretReadAnomalies(
        [secretRead({ principalArn: established.principalArn, sourceIp: '10.0.0.1' })],
        new Map([[established.principalArn, established]])
      );
      expect(anomalies).toEqual([]);
    });

    it('flags a novel IP with the off-hours and new-service bonuses', () => {
      const noHours = baseline({ ...established, hours: new Array(24).fill(0) });
      const anomalies = secretReadAnomalies(
        [secretRead({ principalArn: established.principalArn })],
        new Map([[established.principalArn, noHours]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0]).toMatchObject({
        type: 'SECRET_READ_NEW_SOURCE_IP',
        deviationMethod: 'baseline',
        offHours: true,
        newService: true,
      });
      expect(anomalies[0].deviationScore).toBe(1);
    });

    it('flags a novel IP at half score when the hour and service are familiar', () => {
      const familiar = baseline({
        ...established,
        services: [
          { source: 's3.amazonaws.com', count: 100, firstSeen: '2026-06-01T00:00:00Z' },
          { source: 'secretsmanager.amazonaws.com', count: 5, firstSeen: '2026-06-01T00:00:00Z' },
        ],
      });
      const anomalies = secretReadAnomalies(
        [secretRead({ principalArn: familiar.principalArn, firstSeen: '2026-09-10T08:00:00Z' })],
        new Map([[familiar.principalArn, familiar]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0].deviationScore).toBe(0.5);
      expect(anomalies[0].offHours).toBeUndefined();
    });

    it('reads the hour of day from an Athena timestamp', () => {
      const hours = new Array(24).fill(0);
      hours[8] = 5;
      const mornings = baseline({ ...established, hours });
      const anomalies = secretReadAnomalies(
        [
          secretRead({
            principalArn: mornings.principalArn,
            firstSeen: '2026-09-10 08:15:00.000 UTC',
          }),
        ],
        new Map([[mornings.principalArn, mornings]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0].offHours).toBeUndefined();
    });

    it('does not flag a sparse principal reading from an IP in its history', () => {
      const sparse = baseline({
        principalArn: 'arn:aws:iam::111122223333:role/weekly-batch',
        activeDays: 10,
        firstSeen: '2026-06-01T00:00:00Z',
        ips: [
          {
            ip: '198.51.100.7',
            count: 40,
            firstSeen: '2026-06-01T00:00:00Z',
            lastSeen: '2026-09-01T00:00:00Z',
          },
        ],
      });
      const anomalies = secretReadAnomalies(
        [secretRead({ principalArn: sparse.principalArn })],
        new Map([[sparse.principalArn, sparse]])
      );
      expect(anomalies).toEqual([]);
    });

    it('falls back to the fixed window while the principal is too young to baseline', () => {
      const young = baseline({
        principalArn: 'arn:aws:iam::111122223333:role/young',
        activeDays: 10,
        firstSeen: '2026-07-01T00:00:00Z',
      });
      const read = secretRead({ principalArn: young.principalArn });

      const flagged = secretReadAnomalies([read], new Map([[young.principalArn, young]]));
      expect(flagged).toHaveLength(1);
      expect(flagged[0]).toMatchObject({ deviationMethod: 'threshold', baselineSampleDays: 10 });

      // The old 30-day margin still applies: a principal first seen ten days
      // before the read is not a novel-IP incident.
      const tooNew = baseline({ ...young, firstSeen: '2026-08-31T00:00:00Z' });
      expect(secretReadAnomalies([read], new Map([[young.principalArn, tooNew]]))).toEqual([]);
    });

    it('claims nothing about a principal with no baseline history', () => {
      expect(secretReadAnomalies([secretRead()], new Map())).toEqual([]);
    });

    it('stays on the fixed window just below the cold-start gate', () => {
      const borderline = baseline({
        principalArn: 'arn:aws:iam::111122223333:role/borderline',
        activeDays: BASELINE_COLD_START_DAYS - 1,
        firstSeen: '2026-07-01T00:00:00Z',
      });
      const anomalies = secretReadAnomalies(
        [secretRead({ principalArn: borderline.principalArn })],
        new Map([[borderline.principalArn, borderline]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0].deviationMethod).toBe('threshold');
    });
  });

  describe('AccessDenied volume is judged against the principal own rate', () => {
    const noisyCi = baseline({
      principalArn: 'arn:aws:iam::111122223333:role/ci-deployer',
      deniedMeanPerDay: 100,
      deniedStdPerDay: 0,
      activeDays: 83,
    });

    it('does not flag a noisy CI principal at its normal volume', () => {
      const anomalies = deniedAnomalies(
        [denied({ principalArn: noisyCi.principalArn, eventCount: 300 })],
        new Map([[noisyCi.principalArn, noisyCi]])
      );
      expect(anomalies).toEqual([]);
    });

    it('flags the same principal when the volume exceeds its own spread', () => {
      const anomalies = deniedAnomalies(
        [denied({ principalArn: noisyCi.principalArn, eventCount: 900 })],
        new Map([[noisyCi.principalArn, noisyCi]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0]).toMatchObject({
        type: 'ACCESS_DENIED_SPIKE',
        deviationMethod: 'baseline',
        baselineExpected: 700,
        baselineSampleDays: 83,
      });
      expect(anomalies[0].deviationScore).toBeCloseTo(0.66, 2);
    });

    it('keeps the fixed floor for a principal with no denial history', () => {
      const quiet = baseline({ principalArn: 'arn:aws:iam::111122223333:user/human' });
      const anomalies = deniedAnomalies(
        [denied({ principalArn: quiet.principalArn, eventCount: 25 })],
        new Map([[quiet.principalArn, quiet]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0]).toMatchObject({
        deviationMethod: 'baseline',
        baselineExpected: ACCESS_DENIED_SPIKE_THRESHOLD,
      });
    });

    it('applies the plain threshold during cold start', () => {
      const young = baseline({
        principalArn: 'arn:aws:iam::111122223333:role/new',
        activeDays: BASELINE_COLD_START_DAYS - 20,
      });
      const anomalies = deniedAnomalies(
        [denied({ principalArn: young.principalArn, eventCount: 30 })],
        new Map([[young.principalArn, young]])
      );
      expect(anomalies).toHaveLength(1);
      expect(anomalies[0]).toMatchObject({ deviationMethod: 'threshold', baselineExpected: 20 });
      expect(anomalies[0].deviationScore).toBeCloseTo(0.75, 2);
    });

    it('applies the plain threshold when there is no baseline at all', () => {
      const anomalies = deniedAnomalies(
        [denied({ principalArn: 'arn:aws:iam::1:role/gone', eventCount: 19 })],
        new Map()
      );
      expect(anomalies).toEqual([]);
      const flagged = deniedAnomalies(
        [denied({ principalArn: 'arn:aws:iam::1:role/gone', eventCount: 20 })],
        new Map()
      );
      expect(flagged).toHaveLength(1);
      expect(flagged[0].deviationMethod).toBe('threshold');
    });
  });
});
