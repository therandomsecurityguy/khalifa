import type { Request, Response } from 'express';

const getIssueById = jest.fn();
const getResource = jest.fn();
const getResources = jest.fn();
const getTrustedPrincipals = jest.fn();
const mockBuildIssueRemediation = jest.fn((_ruleId: string, _resources: unknown[]) => ({
  note: 'Advisory only.',
  snippets: [
    {
      id: 'deactivate-stale-key',
      label: 'AWS CLI — deactivate the stale key',
      language: 'bash' as const,
      body: 'aws iam update-access-key --user-name ci-deployer --status Inactive',
    },
  ],
}));

jest.mock('@khalifa/risk-engine', () => ({
  DynamoDBIssueRepository: jest.fn().mockImplementation(() => ({ getIssueById })),
  PostureTrendStore: jest.fn(),
  buildIssueRemediation: mockBuildIssueRemediation,
}));
jest.mock('../services/api-dependencies', () => ({
  getApiNeptuneClient: () => ({ getResource, getResources, getTrustedPrincipals }),
}));

let getIssue: typeof import('../routes/issues').getIssue;

function response(): Response & { body?: any } {
  const res: any = {};
  res.status = () => res;
  res.json = (body: unknown) => Object.assign(res, { body });
  return res;
}

describe('issue detail remediation', () => {
  beforeAll(async () => {
    ({ getIssue } = await import('../routes/issues'));
  });

  beforeEach(() => {
    getIssueById.mockReset();
    getResource.mockReset().mockResolvedValue(null);
    getResources.mockReset().mockResolvedValue([]);
    getTrustedPrincipals.mockReset().mockResolvedValue([]);
    mockBuildIssueRemediation.mockClear();
  });

  it('builds snippets from the issue rule and its resources', async () => {
    const resources = [
      {
        resourceId: 'arn:aws:iam::111122223333:user/ci-deployer',
        resourceType: 'IamUser',
        resourceName: 'ci-deployer',
      },
      {
        resourceId: 'arn:aws:iam::111122223333:user/ci-deployer/access-key/AKIAX3L7Q',
        resourceType: 'AccessKey',
        resourceName: 'AKIAX3L7Q',
      },
    ];
    getIssueById.mockResolvedValue({
      id: 'issue-id',
      ruleId: 'RULE-013',
      resourcesInvolved: resources,
    });

    const res = response();
    await getIssue({ params: { id: 'issue-id' } } as unknown as Request<{ id: string }>, res);

    expect(mockBuildIssueRemediation).toHaveBeenCalledWith('RULE-013', resources);
    expect(res.body.remediation).toEqual({
      note: 'Advisory only.',
      snippets: [expect.objectContaining({ id: 'deactivate-stale-key', language: 'bash' })],
    });
  });

  it('serves the advisory note alone for rules without snippets', async () => {
    getIssueById.mockResolvedValue({
      id: 'issue-id',
      ruleId: 'RULE-005',
      resourcesInvolved: [],
    });
    mockBuildIssueRemediation.mockReturnValueOnce({ note: 'Advisory only.', snippets: [] });

    const res = response();
    await getIssue({ params: { id: 'issue-id' } } as unknown as Request<{ id: string }>, res);

    expect(res.body.remediation).toEqual({ note: 'Advisory only.', snippets: [] });
  });
});
