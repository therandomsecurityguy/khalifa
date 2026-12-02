import { REMEDIATION_NOTE, REMEDIATION_RULES, buildIssueRemediation } from './remediation';
import { getRuleById } from './rules';
import type { ResourceInvolved } from './types';

const account = '111122223333';

function iamUser(resourceName?: string, resourceId?: string): ResourceInvolved {
  return {
    resourceId: resourceId ?? `arn:aws:iam::${account}:user/${resourceName ?? 'nobody'}`,
    resourceType: 'IamUser',
    ...(resourceName ? { resourceName } : {}),
  };
}

function accessKey(resourceName?: string): ResourceInvolved {
  return {
    resourceId: `arn:aws:iam::${account}:user/ci-deployer/access-key/AKIAX3L7Q`,
    resourceType: 'AccessKey',
    ...(resourceName ? { resourceName } : {}),
  };
}

describe('remediation snippets', () => {
  it('pins the reviewed rule coverage', () => {
    expect(REMEDIATION_RULES).toEqual([
      'RULE-002',
      'RULE-007',
      'RULE-008',
      'RULE-011',
      'RULE-013',
      'RULE-014',
      'RULE-015',
      'RULE-017',
      'RULE-019',
      'RULE-024',
      'RULE-025',
      'RULE-026',
      'RULE-027',
      'RULE-028',
      'RULE-031',
      'RULE-038',
      'RULE-039',
      'RULE-040',
    ]);
  });

  it('only covers rules that exist', () => {
    for (const ruleId of REMEDIATION_RULES) {
      expect(getRuleById(ruleId)).toBeDefined();
    }
  });

  it('gives every covered rule at least one well-formed snippet', () => {
    for (const ruleId of REMEDIATION_RULES) {
      const remediation = buildIssueRemediation(ruleId);
      expect(remediation.note).toBe(REMEDIATION_NOTE);
      expect(remediation.snippets.length).toBeGreaterThan(0);
      expect(new Set(remediation.snippets.map((snippet) => snippet.id)).size).toBe(
        remediation.snippets.length
      );
      for (const snippet of remediation.snippets) {
        expect(snippet.label.trim().length).toBeGreaterThan(0);
        expect(snippet.body.trim().length).toBeGreaterThan(0);
        expect(['bash', 'hcl']).toContain(snippet.language);
      }
    }
  });

  it('fills the command from the issue resources', () => {
    const remediation = buildIssueRemediation('RULE-013', [
      iamUser('ci-deployer'),
      accessKey('AKIAX3L7Q'),
    ]);
    expect(remediation.snippets[0].body).toContain('--user-name ci-deployer');
    expect(remediation.snippets[0].body).toContain('--access-key-id AKIAX3L7Q');
    expect(remediation.snippets[0].body).not.toContain('<');
  });

  it('derives identifiers from ARNs when the name is absent', () => {
    const eks = buildIssueRemediation('RULE-019', [
      { resourceId: `arn:aws:eks:us-west-2:${account}:cluster/prod`, resourceType: 'EksCluster' },
    ]);
    expect(eks.snippets[0].body).toContain('--name prod');

    const rds = buildIssueRemediation('RULE-008', [
      { resourceId: `arn:aws:rds:us-east-1:${account}:db:orders`, resourceType: 'RdsInstance' },
    ]);
    expect(rds.snippets[0].body).toContain('--db-instance-identifier orders');

    const sg = buildIssueRemediation('RULE-002', [
      {
        resourceId: `arn:aws:ec2:us-east-1:${account}:security-group/sg-0abc1234`,
        resourceType: 'SecurityGroup',
      },
    ]);
    expect(sg.snippets[0].body).toContain('--group-id sg-0abc1234');

    const bucket = buildIssueRemediation('RULE-007', [
      { resourceId: 'arn:aws:s3:::app-logs', resourceType: 'S3Bucket' },
    ]);
    expect(bucket.snippets[0].body).toContain('--bucket app-logs');
    expect(bucket.snippets[1].body).toContain('bucket = "app-logs"');

    const user = buildIssueRemediation('RULE-013', [
      iamUser(undefined, `arn:aws:iam::${account}:user/path/team/deployer`),
    ]);
    expect(user.snippets[0].body).toContain('--user-name deployer');
  });

  it('falls back to explicit placeholders when nothing is derivable', () => {
    const remediation = buildIssueRemediation('RULE-002');
    expect(remediation.snippets[0].body).toContain('<security-group-id>');
  });

  it('never lets a resource name smuggle shell metacharacters into a command', () => {
    const hostileName = '$(reboot)';
    const withName = buildIssueRemediation('RULE-013', [iamUser(hostileName), accessKey()]);
    expect(withName.snippets[0].body).toContain('--user-name <user-name>');
    expect(withName.snippets[0].body).not.toContain('reboot');

    const fromArn = buildIssueRemediation('RULE-013', [
      iamUser(undefined, `arn:aws:iam::${account}:user/${hostileName}`),
      accessKey(),
    ]);
    expect(fromArn.snippets[0].body).toContain('--user-name <user-name>');
    expect(fromArn.snippets[0].body).not.toContain('reboot');
  });

  it('is deterministic for the same issue', () => {
    const resources = [
      iamUser('ci-deployer'),
      accessKey('AKIAX3L7Q'),
      { resourceId: `arn:aws:kms:us-east-1:${account}:key/abc`, resourceType: 'KmsKey' },
    ];
    expect(buildIssueRemediation('RULE-013', resources)).toEqual(
      buildIssueRemediation('RULE-013', resources)
    );
  });

  it('serves the advisory note without snippets for uncovered rules', () => {
    expect(buildIssueRemediation('RULE-005')).toEqual({
      note: REMEDIATION_NOTE,
      snippets: [],
    });
  });
});
