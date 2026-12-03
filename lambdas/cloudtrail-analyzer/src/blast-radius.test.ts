import type { GraphSubmitter } from '../../shared/graph-scan';
import { BLAST_RADIUS_WEIGHTS, fetchBlastRadii, principalVertexId } from './blast-radius';

describe('principalVertexId', () => {
  it('resolves STS sessions to their role, strips role paths, keeps users', () => {
    expect(principalVertexId('arn:aws:sts::111122223333:assumed-role/AdminRole/session-1')).toBe(
      'arn:aws:iam::111122223333:role/AdminRole'
    );
    expect(principalVertexId('arn:aws:iam::111122223333:role/service-role/MyRole')).toBe(
      'arn:aws:iam::111122223333:role/MyRole'
    );
    expect(principalVertexId('arn:aws:iam::111122223333:user/alice')).toBe(
      'arn:aws:iam::111122223333:user/alice'
    );
  });

  it('leaves identities without a principal vertex unresolved', () => {
    expect(principalVertexId('arn:aws:iam::111122223333:root')).toBeUndefined();
    expect(principalVertexId('arn:aws:iam::111122223333:saml-provider/okta')).toBeUndefined();
    expect(principalVertexId('not-an-arn')).toBeUndefined();
  });
});

describe('fetchBlastRadii', () => {
  it('maps graph rows to radii and defaults everyone else to unknown', async () => {
    const submit = jest.fn(async (query: unknown) => {
      expect(String(query)).toContain("hasLabel(within('IamRole', 'IamUser'))");
      expect(String(query)).toContain("outE('CAN_ESCALATE_TO')");
      return [
        new Map<string, unknown>([
          ['id', 'arn:aws:iam::111122223333:role/AdminRole'],
          ['admin', true],
          ['escalates', 0],
        ]),
        { id: 'arn:aws:iam::111122223333:user/alice', admin: false, escalates: 2 },
      ];
    });
    const submitter = { submit } as unknown as GraphSubmitter;

    const radii = await fetchBlastRadii(submitter, [
      'arn:aws:sts::111122223333:assumed-role/AdminRole/session-9',
      'arn:aws:iam::111122223333:user/alice',
      'arn:aws:iam::111122223333:root',
    ]);

    expect(radii.get('arn:aws:sts::111122223333:assumed-role/AdminRole/session-9')).toBe('admin');
    expect(radii.get('arn:aws:iam::111122223333:user/alice')).toBe('escalates');
    expect(radii.get('arn:aws:iam::111122223333:root')).toBe('unknown');
  });

  it('queries nothing when no principal resolves to a vertex', async () => {
    const submit = jest.fn();
    const radii = await fetchBlastRadii({ submit } as unknown as GraphSubmitter, [
      'arn:aws:iam::111122223333:root',
    ]);

    expect(submit).not.toHaveBeenCalled();
    expect(radii.get('arn:aws:iam::111122223333:root')).toBe('unknown');
  });

  it('weights a principal that can escalate (or is admin) highest', () => {
    expect(BLAST_RADIUS_WEIGHTS).toEqual({ escalates: 1, admin: 1, unknown: 0.75, none: 0.5 });
  });
});
