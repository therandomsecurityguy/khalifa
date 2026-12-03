import type { Request, Response } from 'express';
import { getAccess } from '../routes/access';

describe('GET /access', () => {
  afterEach(() => {
    delete process.env.ACCESS_TRUSTED_EMAIL_DOMAIN;
  });

  const call = () => {
    const json = jest.fn();
    getAccess({} as Request, { json } as unknown as Response);
    return json.mock.calls[0][0];
  };

  it('returns the group-to-role assignments, most privileged first, and the normalized domain', () => {
    process.env.ACCESS_TRUSTED_EMAIL_DOMAIN = ' Example.COM ';
    expect(call()).toEqual({
      assignments: [
        { group: 'khalifa-admin', role: 'Admin' },
        { group: 'khalifa-analyst', role: 'Analyst' },
        { group: 'khalifa-viewer', role: 'Viewer' },
      ],
      defaultRole: 'Viewer',
      domain: 'example.com',
    });
  });

  it('reports an empty domain when any Access-vouched email is trusted', () => {
    expect(call()).toEqual({
      assignments: expect.any(Array),
      defaultRole: 'Viewer',
      domain: '',
    });
  });
});
