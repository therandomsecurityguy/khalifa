import type { TrustCenterStatus } from '@/types';

/** A trust-center status for page tests. */
export function trustCenterStatus(overrides: Partial<TrustCenterStatus> = {}): TrustCenterStatus {
  return {
    status: 'OK',
    generatedAt: '2026-11-30T11:00:00.000Z',
    baselineAvailable: true,
    cis: [
      {
        id: '1.8',
        source: 'CIS',
        title: 'Password length',
        state: 'NOT_PUBLISHABLE',
        currentStatus: 'PASS',
        khalifaStatus: 'FAIL',
        disagreements: 2,
        blockedBy: ['NOT_ALLOWLISTED'],
        stableDays: 9,
        failing: [],
        exceptionIds: [],
      },
      {
        id: '3.1',
        source: 'CIS',
        title: 'CloudTrail',
        state: 'PASS',
        currentStatus: 'PASS',
        khalifaStatus: 'PASS',
        disagreements: 0,
        blockedBy: [],
        stableDays: 20,
        failing: [],
        exceptionIds: [],
      },
    ],
    requirements: [
      {
        framework: 'SOC2',
        requirement: 'CC6.6',
        title: 'Boundary protection',
        section: 'Logical access',
        status: 'BLOCKED',
        controls: [
          {
            id: '5.2',
            source: 'CIS',
            title: 'No admin ports open to the world',
            state: 'NOT_PUBLISHABLE',
            currentStatus: 'FAIL',
            blockedBy: ['NOT_ALLOWLISTED'],
            stableDays: 2,
            failing: [{ accountId: '111111111111', regions: ['us-west-2'], findings: 4 }],
            exceptionIds: [],
          },
          { id: 'KH-5.1', source: 'BASELINE', title: 'Baseline 5.1', state: 'PASS' },
        ],
      },
    ],
    exceptions: [
      {
        id: 'EXC-1',
        control: 'RDS.2',
        requirement: '2.3.3',
        resource: 'arn:aws:rds:us-west-2:111111111111:db:analytics',
        owner: 'data-platform',
        expiresOn: '2026-12-05',
        state: 'EXPIRING_SOON',
        matchedFindings: 1,
      },
    ],
    regressionBaseline: '2026-11-30T07:00:00.000Z',
    regressionCount: 1,
    regressions: [
      {
        requirement: '5.2',
        control: 'EC2.53',
        accountId: '111111111111',
        region: 'us-west-2',
        resourceId: 'arn:aws:ec2:us-west-2:111111111111:security-group/sg-1',
        reason: 'NEW_FAILURE',
      },
    ],
    newlyFailing: ['5.2'],
    ...overrides,
  };
}
