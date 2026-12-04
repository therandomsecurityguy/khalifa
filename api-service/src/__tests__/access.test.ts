import type { Request, Response } from 'express';

const listGroupMembers = jest.fn();

jest.mock('../services/cognito-directory', () => ({
  ...jest.requireActual('../services/cognito-directory'),
  CognitoDirectory: jest.fn().mockImplementation(() => ({ listGroupMembers })),
}));

import { getAccess } from '../routes/access';

describe('GET /access', () => {
  afterEach(() => {
    delete process.env.COGNITO_USER_POOL_ID;
    delete process.env.ACCESS_TRUSTED_EMAIL_DOMAIN;
    listGroupMembers.mockReset();
  });

  const call = async () => {
    const json = jest.fn();
    await getAccess({} as Request, { json } as unknown as Response);
    return json.mock.calls[0][0];
  };

  it('returns the group-to-role model, most privileged first, and the normalized domain', async () => {
    process.env.ACCESS_TRUSTED_EMAIL_DOMAIN = ' Example.COM ';

    const body = await call();

    expect(body).toEqual({
      assignments: [
        { group: 'khalifa-admin', role: 'Admin', members: [], membersTruncated: false },
        { group: 'khalifa-analyst', role: 'Analyst', members: [], membersTruncated: false },
        { group: 'khalifa-viewer', role: 'Viewer', members: [], membersTruncated: false },
      ],
      defaultRole: 'Viewer',
      domain: 'example.com',
      membersUnavailable: true,
    });
    expect(listGroupMembers).not.toHaveBeenCalled();
  });

  it("attaches each group's bounded members when the pool is wired", async () => {
    process.env.COGNITO_USER_POOL_ID = 'us-west-2_pool';
    listGroupMembers.mockImplementation(async (group: string) =>
      group === 'khalifa-admin'
        ? {
            members: [
              {
                username: 'admin',
                email: 'admin@example.com',
                status: 'CONFIRMED',
                enabled: true,
              },
            ],
            truncated: true,
          }
        : { members: [], truncated: false }
    );

    const body = await call();

    expect(listGroupMembers).toHaveBeenCalledTimes(3);
    expect(listGroupMembers).toHaveBeenCalledWith('khalifa-admin', 100);
    expect(body.membersUnavailable).toBe(false);
    expect(body.assignments[0]).toMatchObject({
      group: 'khalifa-admin',
      role: 'Admin',
      membersTruncated: true,
      members: [
        { username: 'admin', email: 'admin@example.com', status: 'CONFIRMED', enabled: true },
      ],
    });
  });

  it('degrades to the group model when the directory read fails', async () => {
    process.env.COGNITO_USER_POOL_ID = 'us-west-2_pool';
    listGroupMembers.mockRejectedValue(new Error('denied'));
    const error = jest.spyOn(console, 'error').mockImplementation(() => {});

    try {
      const body = await call();

      expect(body.membersUnavailable).toBe(true);
      expect(body.assignments).toHaveLength(3);
      expect(body.assignments.every((assignment: any) => assignment.members.length === 0)).toBe(
        true
      );
      expect(error).toHaveBeenCalledWith('Access: member listing failed', 'Error');
    } finally {
      error.mockRestore();
    }
  });

  it('reports an empty domain when any Access-vouched email is trusted', async () => {
    const body = await call();
    expect(body.domain).toBe('');
  });
});
