import { S3Client } from '@aws-sdk/client-s3';
import type { Classifier } from './classifier';
import type { MacieScanner } from './macie-classifier';
import {
  isKmsError,
  modelArtifact,
  scanBuckets,
  scanErrorType,
  scanObject,
  type ScanBudget,
} from './s3-sampler';

// The AWS key fixtures are assembled from parts so the test source is not
// itself a contiguous secret-shaped literal, which GitHub push protection
// rejects.
const VALID_AWS_KEY = ['AKIA', 'CI2FM6E2XRLIB2GU'].join('');
const PLACEHOLDER_AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

const noopClassifier: Classifier = {
  name: 'noop',
  classify: jest.fn().mockResolvedValue([]),
};

function macieScanner(overrides: Partial<MacieScanner> = {}): MacieScanner {
  return {
    getFindingsForBucket: jest.fn().mockResolvedValue({ matches: [], locations: [] }),
    hasCoverage: jest.fn().mockResolvedValue(false),
    listBuckets: jest.fn().mockResolvedValue([]),
    ...overrides,
  };
}

describe('isKmsError', () => {
  it('detects KMS error names and messages', () => {
    const kmsNamed = new Error('denied');
    kmsNamed.name = 'KMS.AccessDeniedException';
    expect(isKmsError(kmsNamed)).toBe(true);

    expect(isKmsError(new Error('The ciphertext refers to a customer master key'))).toBe(true);
    expect(isKmsError(new Error('Access to KMS key is denied'))).toBe(true);
  });

  it('does not flag unrelated errors', () => {
    expect(isKmsError(new Error('AccessDenied'))).toBe(false);
    expect(isKmsError(new Error('NoSuchKey'))).toBe(false);
    expect(isKmsError('not an error')).toBe(false);
  });
});

describe('scanBuckets tagged-only gate', () => {
  function client(tags: Record<string, Array<{ Key: string; Value: string }> | undefined>) {
    const send = jest.fn(async (command: { constructor: { name: string }; input: any }) => {
      switch (command.constructor.name) {
        case 'ListBucketsCommand':
          return { Buckets: Object.keys(tags).map((Name) => ({ Name })) };
        case 'GetBucketTaggingCommand': {
          const set = tags[command.input.Bucket];
          if (!set) throw Object.assign(new Error('no tags'), { name: 'NoSuchTagSet' });
          return { TagSet: set };
        }
        case 'ListObjectsV2Command':
          return { Contents: [] };
      }
      throw new Error(`Unexpected command: ${command.constructor.name}`);
    });
    return { send } as unknown as S3Client & { send: jest.Mock };
  }

  it('samples only buckets tagged dspm-scan=true', async () => {
    const s3Client = client({
      'opted-in': [{ Key: 'dspm-scan', Value: 'true' }],
      untagged: undefined,
      'opted-out': [{ Key: 'dspm-scan', Value: 'false' }],
    });

    const results = await scanBuckets(s3Client, [noopClassifier], 'tagged-only');

    expect(results.map((r) => [r.bucketName, r.result !== null])).toEqual([
      ['opted-in', true],
      ['untagged', false],
      ['opted-out', false],
    ]);
    expect(
      s3Client.send.mock.calls.filter(([c]) => c.constructor.name === 'ListObjectsV2Command')
    ).toHaveLength(1);
  });

  it("does not read tags in 'all' mode", async () => {
    const s3Client = client({ any: undefined });

    await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(
      s3Client.send.mock.calls.some(([c]) => c.constructor.name === 'GetBucketTaggingCommand')
    ).toBe(false);
  });
});

describe('scanBuckets KMS skip tracking', () => {
  it('counts KMS-encrypted objects as skippedKms rather than scanned', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'kms-bucket' }] };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'secret.txt', Size: 10 }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          const error = new Error('The ciphertext refers to a customer master key');
          error.name = 'KMS.AccessDeniedException';
          throw error;
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(results).toHaveLength(1);
    expect(results[0].result).toMatchObject({
      sampleSize: 0,
      skippedKms: 1,
      secretCount: 0,
    });
  });

  it('counts non-KMS read failures as scanned, not skippedKms', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'denied-bucket' }] };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'secret.txt', Size: 10 }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          throw new Error('AccessDenied');
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(results[0].result).toMatchObject({
      sampleSize: 1,
      skippedKms: 0,
    });
  });
});

describe('scanBucket transfer and budget guardrails', () => {
  it('reads objects with a byte range so transfer is capped at the sample size', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'content-bucket' }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          return {
            Body: { transformToString: jest.fn().mockResolvedValue(VALID_AWS_KEY) },
          };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'creds.txt', Size: 500 }] };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(results[0].result).toMatchObject({ sampleSize: 1 });
    const send = s3Client.send as unknown as jest.Mock;
    const getObject = send.mock.calls.find(
      ([command]: [{ input: { Range?: string } }]) =>
        command.constructor.name === 'GetObjectCommand'
    );
    expect((getObject![0] as { input: { Range?: string } }).input.Range).toBe('bytes=0-262143');
  });

  it('skips an object whose ContentRange total exceeds the large-object cap', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'big-bucket' }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          return {
            Body: { transformToString: jest.fn().mockResolvedValue('partial') },
            ContentRange: 'bytes 0-262143/5000000',
          };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'big.txt', Size: 262144 }] };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(results[0].result).toMatchObject({ sampleSize: 1, skippedKms: 0 });
    expect(results[0].result?.piiTypes).toHaveLength(0);
  });

  it('stops sampling once the classification budget deadline has passed', async () => {
    let getObjectCalls = 0;
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'budget-bucket' }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          getObjectCalls++;
          return { Body: { transformToString: jest.fn().mockResolvedValue('clean text') } };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return {
            Contents: [
              { Key: 'a', Size: 1 },
              { Key: 'b', Size: 1 },
              { Key: 'c', Size: 1 },
            ],
          };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const budget: ScanBudget = { deadlineAt: Date.now() - 1 };
    const results = await scanBuckets(s3Client, [noopClassifier], 'all', undefined, budget);

    expect(getObjectCalls).toBe(0);
    expect(results[0].result).toMatchObject({ sampleSize: 0 });
    // The flag the handler uses to keep earlier findings: set only when the
    // budget actually stopped sampling.
    expect(budget.exhausted).toBe(true);
  });
});

describe('scanBuckets coverage classification', () => {
  function client(
    names: string[],
    tags: Record<string, Array<{ Key: string; Value: string }>> = {}
  ) {
    return {
      send: jest.fn(async (command: { constructor: { name: string }; input: any }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: names.map((Name) => ({ Name })) };
        }
        if (command.constructor.name === 'GetBucketTaggingCommand') {
          const set = tags[command.input.Bucket];
          if (!set) throw Object.assign(new Error('no tags'), { name: 'NoSuchTagSet' });
          return { TagSet: set };
        }
        if (command.constructor.name === 'ListObjectsV2Command') return { Contents: [] };
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client & { send: jest.Mock };
  }

  it('scans an untagged Macie-covered bucket in tagged-only mode without reading objects', async () => {
    const scanner = macieScanner({
      hasCoverage: jest.fn().mockResolvedValue(true),
      getFindingsForBucket: jest.fn().mockResolvedValue({
        matches: [{ piiType: 'ssn', count: 1, confidence: 0.95 }],
        locations: [],
      }),
    });
    const s3Client = client(['prod-data']);

    const results = await scanBuckets(s3Client, [noopClassifier], 'tagged-only', scanner);

    expect(results[0]).toMatchObject({
      bucketName: 'prod-data',
      engine: 'macie',
      macieCovered: true,
      optedIn: false,
    });
    expect(scanner.getFindingsForBucket).toHaveBeenCalledWith('prod-data');
    expect(
      s3Client.send.mock.calls.some(([c]) => c.constructor.name === 'ListObjectsV2Command')
    ).toBe(false);
  });

  it('classifies a bucket that is neither covered nor tagged as uncovered', async () => {
    const s3Client = client(['orphan']);

    const results = await scanBuckets(s3Client, [noopClassifier], 'tagged-only');

    expect(results[0]).toMatchObject({
      bucketName: 'orphan',
      engine: 'none',
      macieCovered: false,
      optedIn: false,
      result: null,
    });
  });
});

describe('scanBuckets Macie-primary routing', () => {
  it('uses Macie findings only and never downloads objects for covered buckets', async () => {
    const getObject = jest.fn();
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'macie-bucket' }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          getObject();
          return { Body: { transformToString: jest.fn().mockResolvedValue('secret') } };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const scanner = macieScanner({
      hasCoverage: jest.fn().mockResolvedValue(true),
      getFindingsForBucket: jest.fn().mockResolvedValue({
        matches: [{ piiType: 'aws_access_key', count: 3, confidence: 0.95 }],
        locations: [{ ref: 'keys.txt', piiTypes: ['aws_access_key'], count: 3, findingId: 'f1' }],
      }),
    });

    const results = await scanBuckets(s3Client, [noopClassifier], 'all', scanner);

    expect(results).toHaveLength(1);
    expect(results[0].result).toMatchObject({
      piiTypes: ['aws_access_key'],
      sampleSize: 0,
      classifier: 'macie',
      locations: [{ ref: 'keys.txt', piiTypes: ['aws_access_key'], count: 3, findingId: 'f1' }],
    });
    expect(scanner.hasCoverage).toHaveBeenCalledWith('macie-bucket');
    // Exactly once: a second check inside scanBucket let a transient
    // DescribeBuckets failure fall through to the regex path.
    expect(scanner.hasCoverage).toHaveBeenCalledTimes(1);
    expect(scanner.getFindingsForBucket).toHaveBeenCalledWith('macie-bucket');
    expect(getObject).not.toHaveBeenCalled();
  });

  it('falls back to the regex sampler for buckets Macie does not cover', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'uncovered-bucket' }] };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'secret.txt', Size: 10 }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          return {
            Body: { transformToString: jest.fn().mockResolvedValue(PLACEHOLDER_AWS_KEY) },
          };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const scanner = macieScanner({ hasCoverage: jest.fn().mockResolvedValue(false) });

    const results = await scanBuckets(s3Client, [noopClassifier], 'all', scanner);

    expect(results[0].result).toMatchObject({
      sampleSize: 1,
      classifier: 'noop',
    });
    expect(scanner.getFindingsForBucket).not.toHaveBeenCalled();
  });
});

describe('scanBuckets locations', () => {
  it('attributes matches to object keys, dropping keys with unsafe characters', async () => {
    const classifier: Classifier = {
      name: 'capture',
      classify: jest.fn(async () => [{ piiType: 'email' as const, count: 2, confidence: 0.9 }]),
    };
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'keys-bucket' }] };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return {
            Contents: [
              { Key: 'a/contact.csv', Size: 10 },
              { Key: 'hidden\u202Egnp.exe', Size: 10 },
              { Key: 'b/notes.txt', Size: 10 },
            ],
          };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          return { Body: { transformToString: jest.fn().mockResolvedValue('email@example.com') } };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [classifier], 'all');

    expect(results[0].result?.locations).toEqual([
      { ref: 'a/contact.csv', piiTypes: ['email'], count: 2 },
      { ref: 'b/notes.txt', piiTypes: ['email'], count: 2 },
    ]);
  });
});

describe('scan failure reasons', () => {
  const named = (name: string, httpStatusCode?: number) =>
    Object.assign(new Error('raw message'), { name, $metadata: { httpStatusCode } });

  it('maps errors to a fixed type, never the raw message', () => {
    expect(scanErrorType(named('ThrottlingException', 429))).toBe('throttled');
    expect(scanErrorType(named('SlowDown'))).toBe('throttled');
    expect(scanErrorType(named('AccessDenied', 403))).toBe('access-denied');
    expect(scanErrorType(named('NoSuchBucket', 404))).toBe('not-found');
    expect(scanErrorType(named('ValidationException', 400))).toBe('invalid-request');
    expect(scanErrorType(new Error('boom'))).toBe('other');
    expect(scanErrorType('not an error')).toBe('other');
  });

  it('records the engine that was checking the bucket when it failed', async () => {
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string }; input: any }) => {
        if (command.constructor.name === 'GetBucketTaggingCommand') {
          if (command.input.Bucket === 'by-macie') throw named('NoSuchTagSet', 404);
          throw named('PermanentRedirect', 301);
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;
    const scanner = macieScanner({
      hasCoverage: jest.fn(async (name: string) => name === 'by-macie'),
      getFindingsForBucket: jest.fn().mockRejectedValue(named('ValidationException', 400)),
    });

    const results = await scanBuckets(
      s3Client,
      [noopClassifier],
      'tagged-only',
      scanner,
      undefined,
      [{ name: 'by-macie' }, { name: 'elsewhere' }]
    );

    expect(results).toMatchObject([
      { bucketName: 'by-macie', failedEngine: 'macie', errorType: 'invalid-request' },
      { bucketName: 'elsewhere', failedEngine: 'regex', errorType: 'other' },
    ]);
  });
});

describe('modelArtifact', () => {
  it.each([
    ['models/llama/model-00001-of-00002.safetensors', 'model_weights'],
    ['ckpt/model.gguf', 'model_weights'],
    ['export/saved_model.pb', 'model_weights'],
    ['runs/epoch-3.pt', 'pickled_model'],
    ['hub/pytorch_model.bin', 'pickled_model'],
    ['sk/model.joblib', 'pickled_model'],
  ])('flags %s as %s', (key, type) => {
    expect(modelArtifact(key)?.piiType).toBe(type);
  });

  it('ignores other files, including generic .bin and .pb', () => {
    for (const key of ['logs/app.log', 'data/blob.bin', 'proto/message.pb', 'notes.ptx']) {
      expect(modelArtifact(key)).toBeNull();
    }
  });
});

describe('model artifacts in scans', () => {
  it('reports a large model file from its key without reading it', async () => {
    const send = jest.fn();
    const result = await scanObject(
      { send } as unknown as S3Client,
      'models',
      'runs/epoch-3.pt',
      5_000_000_000,
      []
    );
    expect(result?.piiTypes).toEqual(['pickled_model']);
    expect(send).not.toHaveBeenCalled();
  });

  it('counts a model file in a scheduled scan without downloading it', async () => {
    const getObject = jest.fn();
    const s3Client = {
      send: jest.fn(async (command: { constructor: { name: string } }) => {
        if (command.constructor.name === 'ListBucketsCommand') {
          return { Buckets: [{ Name: 'models-bucket' }] };
        }
        if (command.constructor.name === 'ListObjectsV2Command') {
          return { Contents: [{ Key: 'runs/epoch-3.pt', Size: 5_000_000_000 }] };
        }
        if (command.constructor.name === 'GetObjectCommand') {
          getObject();
          return { Body: { transformToString: jest.fn().mockResolvedValue('') } };
        }
        throw new Error(`Unexpected command: ${command.constructor.name}`);
      }),
    } as unknown as S3Client;

    const results = await scanBuckets(s3Client, [noopClassifier], 'all');

    expect(results[0].result).toMatchObject({
      piiTypes: ['pickled_model'],
      sampleSize: 1,
      locations: [{ ref: 'runs/epoch-3.pt', piiTypes: ['pickled_model'], count: 1 }],
    });
    expect(getObject).not.toHaveBeenCalled();
  });
});
