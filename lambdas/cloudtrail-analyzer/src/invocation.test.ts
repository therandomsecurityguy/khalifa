import {
  INVOCATION_COLD_START_THRESHOLD,
  buildInvocationVolumeQuery,
  detectInvocationSpikes,
  parseInvocationCountRow,
  type DailyInvocationCount,
} from './invocation';

// Fixed clock: the evaluation window is Oct 14-20, the baseline Sep 14-Oct 13.
const NOW = new Date('2026-10-20T12:00:00Z');
const principal = 'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1';
const otherPrincipal = 'arn:aws:sts::111122223333:assumed-role/Other/session-1';

function day(offsetFromEvalEnd: number): string {
  return new Date(Date.parse('2026-10-20T00:00:00Z') + offsetFromEvalEnd * 86_400_000)
    .toISOString()
    .slice(0, 10);
}

function row(dayText: string, count: number, principalArn = principal): DailyInvocationCount {
  return {
    principalArn,
    day: dayText,
    count,
    models: ['anthropic.claude-3-sonnet'],
    firstSeen: `${dayText}T01:00:00Z`,
    lastSeen: `${dayText}T02:00:00Z`,
  };
}

// Every day of the baseline carrying the same count, plus eval days.
function steady(
  baselineCount: number,
  evalCounts: number[],
  principalArn = principal
): DailyInvocationCount[] {
  const rows: DailyInvocationCount[] = [];
  for (let offset = -36; offset <= -7; offset++)
    rows.push(row(day(offset), baselineCount, principalArn));
  evalCounts.forEach((count, index) => rows.push(row(day(-6 + index), count, principalArn)));
  return rows;
}

describe('buildInvocationVolumeQuery', () => {
  it('reads the operator table with a partition predicate and the shared window', () => {
    const sql = buildInvocationVolumeQuery('khalifa_cloudtrail_db', 'model_invocation_logs');
    expect(sql).toContain('FROM khalifa_cloudtrail_db.model_invocation_logs');
    expect(sql).toContain(
      "datehour >= date_format(current_timestamp - interval '37' day, '%Y/%m/%d/%H')"
    );
    expect(sql).toContain("current_timestamp - interval '37' day");
    expect(sql).toContain('identity.arn');
    expect(sql).toContain('array_agg(DISTINCT modelid)');
  });
});

describe('parseInvocationCountRow', () => {
  const data = (values: (string | undefined)[]) => values.map((VarCharValue) => ({ VarCharValue }));

  it('parses a row with models and timestamps', () => {
    expect(
      parseInvocationCountRow(
        data([
          'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1',
          '2026-10-20',
          '120',
          'anthropic.claude-3-sonnet, amazon.titan-text',
          '2026-10-20T01:00:00Z',
          '2026-10-20T02:00:00Z',
        ]),
        2
      )
    ).toEqual({
      principalArn: 'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1',
      day: '2026-10-20',
      count: 120,
      models: ['anthropic.claude-3-sonnet', 'amazon.titan-text'],
      firstSeen: '2026-10-20T01:00:00Z',
      lastSeen: '2026-10-20T02:00:00Z',
    });
  });

  it.each([
    [
      'a missing principal',
      ['', '2026-10-20', '1', 'm', '2026-10-20T01:00:00Z', '2026-10-20T02:00:00Z'],
    ],
    [
      'a malformed day',
      ['arn:x', '2026/10/20', '1', 'm', '2026-10-20T01:00:00Z', '2026-10-20T02:00:00Z'],
    ],
    [
      'a non-integer count',
      ['arn:x', '2026-10-20', 'many', 'm', '2026-10-20T01:00:00Z', '2026-10-20T02:00:00Z'],
    ],
    [
      'a malformed timestamp',
      ['arn:x', '2026-10-20', '1', 'm', 'yesterday', '2026-10-20T02:00:00Z'],
    ],
  ])('rejects %s', (_name, values) => {
    expect(() => parseInvocationCountRow(data(values), 2)).toThrow();
  });

  it('rejects the wrong column count', () => {
    expect(() => parseInvocationCountRow(data(['a']), 2)).toThrow('expected 6 columns');
  });
});

describe('detectInvocationSpikes', () => {
  it('does not flag a steady principal at its normal level', () => {
    expect(detectInvocationSpikes(steady(400, [390, 410, 405]), NOW)).toEqual([]);
  });

  it('flags a volume spike above the principal own baseline', () => {
    const records = detectInvocationSpikes(steady(100, [100, 480]), NOW);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      type: 'AI_INVOCATION_VOLUME_SPIKE',
      principalArn: principal,
      sourceIp: '',
      eventCount: 480,
      basis: 'baseline',
      baselineMean: 100,
    });
    expect(records[0].detail).toContain('models:');
  });

  it('flags a zero-baseline principal crossing the floor as first use', () => {
    // The other principal keeps the dataset spanning the baseline, so the
    // decision is a real baseline comparison rather than cold start.
    const records = detectInvocationSpikes(
      [...steady(100, [100], otherPrincipal), row(day(-1), 80)],
      NOW
    );
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      type: 'AI_INVOCATION_FIRST_USE',
      principalArn: principal,
      eventCount: 80,
      baselineMean: 0,
    });
  });

  it('stays quiet below the floor even for a zero-baseline principal', () => {
    expect(
      detectInvocationSpikes([...steady(100, [100], otherPrincipal), row(day(-1), 40)], NOW)
    ).toEqual([]);
  });

  it('uses the fixed cold-start floor before enough baseline days exist', () => {
    expect(
      detectInvocationSpikes([row(day(-2), INVOCATION_COLD_START_THRESHOLD - 1)], NOW)
    ).toEqual([]);
    const records = detectInvocationSpikes([row(day(-1), INVOCATION_COLD_START_THRESHOLD)], NOW);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      type: 'AI_INVOCATION_VOLUME_SPIKE',
      basis: 'cold-start',
    });
  });
});
