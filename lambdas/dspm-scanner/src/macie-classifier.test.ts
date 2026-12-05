import { MacieClassifier, macieDataType } from './macie-classifier';

function macieClient(send: jest.Mock) {
  return { send } as never;
}

describe('MacieClassifier.hasCoverage', () => {
  it('returns true when the bucket is MONITORED', async () => {
    const send = jest.fn().mockResolvedValue({
      buckets: [
        { bucketName: 'monitored-bucket', automatedDiscoveryMonitoringStatus: 'MONITORED' },
      ],
    });
    const classifier = new MacieClassifier();
    (classifier as unknown as { client: unknown }).client = macieClient(send);

    await expect(classifier.hasCoverage('monitored-bucket')).resolves.toBe(true);
    expect(send.mock.calls[0][0].input.criteria).toEqual({
      bucketName: { eq: ['monitored-bucket'] },
    });
  });

  it('returns false when the bucket is NOT_MONITORED', async () => {
    const send = jest.fn().mockResolvedValue({
      buckets: [
        { bucketName: 'unmonitored-bucket', automatedDiscoveryMonitoringStatus: 'NOT_MONITORED' },
      ],
    });
    const classifier = new MacieClassifier();
    (classifier as unknown as { client: unknown }).client = macieClient(send);

    await expect(classifier.hasCoverage('unmonitored-bucket')).resolves.toBe(false);
  });

  it('returns false when the bucket is absent, and throws when the lookup fails', async () => {
    const empty = new MacieClassifier();
    (empty as unknown as { client: unknown }).client = macieClient(
      jest.fn().mockResolvedValue({ buckets: [] })
    );
    await expect(empty.hasCoverage('missing-bucket')).resolves.toBe(false);

    const failing = new MacieClassifier();
    (failing as unknown as { client: unknown }).client = macieClient(
      jest.fn().mockRejectedValue(new Error('ThrottlingException'))
    );
    await expect(failing.hasCoverage('busy-bucket')).rejects.toThrow('ThrottlingException');
  });
});

describe('MacieClassifier.listBuckets', () => {
  it('pages DescribeBuckets and maps bucket name + account', async () => {
    const send = jest
      .fn()
      .mockResolvedValueOnce({
        buckets: [{ bucketName: 'a', accountId: '111122223333' }],
        nextToken: 'tok',
      })
      .mockResolvedValueOnce({ buckets: [{ bucketName: 'b', accountId: '444455556666' }] });
    const classifier = new MacieClassifier();
    (classifier as unknown as { client: unknown }).client = macieClient(send);

    await expect(classifier.listBuckets()).resolves.toEqual([
      { name: 'a', accountId: '111122223333' },
      { name: 'b', accountId: '444455556666' },
    ]);
    // DescribeBuckets caps maxResults at 50.
    expect(send.mock.calls[0][0].input.maxResults).toBe(50);
    expect(send.mock.calls[1][0].input.nextToken).toBe('tok');
  });

  it('answers hasCoverage from the listed status without another Macie call', async () => {
    const send = jest.fn().mockResolvedValueOnce({
      buckets: [
        {
          bucketName: 'a',
          accountId: '111122223333',
          automatedDiscoveryMonitoringStatus: 'MONITORED',
        },
        {
          bucketName: 'b',
          accountId: '111122223333',
          automatedDiscoveryMonitoringStatus: 'NOT_MONITORED',
        },
      ],
    });
    const classifier = new MacieClassifier();
    (classifier as unknown as { client: unknown }).client = macieClient(send);

    await classifier.listBuckets();
    await expect(classifier.hasCoverage('a')).resolves.toBe(true);
    await expect(classifier.hasCoverage('b')).resolves.toBe(false);
    await expect(classifier.hasCoverage('unlisted')).resolves.toBe(false);
    expect(send).toHaveBeenCalledTimes(1);
  });
});

describe('macieDataType', () => {
  it('maps managed data identifier IDs, folding country variants', () => {
    expect(macieDataType('AWS_CREDENTIALS')).toBe('aws_secret_key');
    expect(macieDataType('CREDIT_CARD_NUMBER_(NO_KEYWORD)')).toBe('credit_card');
    expect(macieDataType('USA_SOCIAL_SECURITY_NUMBER')).toBe('ssn');
    expect(macieDataType('UK_NHS_NUMBER')).toBe('health_insurance_number');
    expect(macieDataType('DRIVERS_LICENSE')).toBe('drivers_license');
    expect(macieDataType('GERMANY_DRIVERS_LICENSE')).toBe('drivers_license');
    expect(macieDataType('USA_PASSPORT_NUMBER')).toBe('passport_number');
    expect(macieDataType('UK_BANK_ACCOUNT_NUMBER')).toBe('bank_account');
    expect(macieDataType('PHONE_NUMBER')).toBe('phone');
    expect(macieDataType('SensitiveData:S3Object/Personal')).toBeUndefined();
    expect(macieDataType('constructor')).toBeUndefined();
  });
});

describe('MacieClassifier.getFindingsForBucket', () => {
  it('counts the detections inside each finding, not the finding type', async () => {
    const send = jest
      .fn()
      .mockResolvedValueOnce({ findingIds: ['f1', 'f2'] })
      .mockResolvedValueOnce({
        findings: [
          {
            id: 'f1',
            type: 'SensitiveData:S3Object/Multiple',
            resourcesAffected: { s3Object: { key: 'exports/users.csv' } },
            classificationDetails: {
              result: {
                sensitiveData: [
                  {
                    category: 'PERSONAL_INFORMATION',
                    detections: [
                      { type: 'USA_SOCIAL_SECURITY_NUMBER', count: 3 },
                      { type: 'UNKNOWN_IDENTIFIER', count: 9 },
                    ],
                  },
                  { category: 'CREDENTIALS', detections: [{ type: 'AWS_CREDENTIALS', count: 1 }] },
                ],
              },
            },
          },
          {
            id: 'f2',
            type: 'SensitiveData:S3Object/Personal',
            resourcesAffected: { s3Object: { key: 'exports/old.csv' } },
            classificationDetails: {
              result: {
                sensitiveData: [{ detections: [{ type: 'USA_SOCIAL_SECURITY_NUMBER', count: 2 }] }],
              },
            },
          },
        ],
      });
    const classifier = new MacieClassifier();
    (classifier as unknown as { client: unknown }).client = macieClient(send);

    await expect(classifier.getFindingsForBucket('bucket')).resolves.toEqual({
      matches: [
        { piiType: 'ssn', count: 5, confidence: 0.95 },
        { piiType: 'aws_secret_key', count: 1, confidence: 0.95 },
      ],
      locations: [
        {
          ref: 'exports/users.csv',
          piiTypes: ['ssn', 'aws_secret_key'],
          count: 4,
          findingId: 'f1',
        },
        { ref: 'exports/old.csv', piiTypes: ['ssn'], count: 2, findingId: 'f2' },
      ],
    });
    expect(send.mock.calls[0][0].input.findingCriteria.criterion).toEqual({
      'resourcesAffected.s3Bucket.name': { eq: ['bucket'] },
      category: { eq: ['CLASSIFICATION'] },
    });
  });
});

it('MacieClassifier.getFindingsForBucket throws instead of reporting nothing on an API error', async () => {
  const classifier = new MacieClassifier();
  (classifier as unknown as { client: unknown }).client = macieClient(
    jest.fn().mockRejectedValue(new Error('ThrottlingException'))
  );
  await expect(classifier.getFindingsForBucket('busy-bucket')).rejects.toThrow(
    'ThrottlingException'
  );
});
