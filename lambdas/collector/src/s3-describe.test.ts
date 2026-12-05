import type { S3Client } from '@aws-sdk/client-s3';
import { describeBucket } from '../index';

// A scripted S3 surface: every describe read the bucket stage makes, with the
// lifecycle answer controllable per test.
function fakeClient(lifecycle: unknown | Error) {
  return {
    send: jest.fn(async (command: { constructor: { name: string } }) => {
      switch (command.constructor.name) {
        case 'GetBucketVersioningCommand':
          return { Status: 'Enabled', MFADelete: 'Disabled' };
        case 'GetBucketEncryptionCommand':
          return {};
        case 'GetBucketLoggingCommand':
          return {};
        case 'GetBucketPolicyStatusCommand':
          return {};
        case 'GetPublicAccessBlockCommand':
          return {};
        case 'GetBucketLifecycleConfigurationCommand':
          if (lifecycle instanceof Error) throw lifecycle;
          return lifecycle;
        default:
          throw new Error(`unexpected command ${command.constructor.name}`);
      }
    }),
  } as unknown as S3Client;
}

function namedError(name: string): Error {
  const error = new Error(name);
  error.name = name;
  return error;
}

describe('describeBucket lifecycle configuration', () => {
  it('records has_lifecycle_configuration when rules exist', async () => {
    const properties = await describeBucket(
      fakeClient({ Rules: [{ ID: 'expire-tmp', Status: 'Enabled' }] }),
      'example-bucket'
    );

    expect(properties).toMatchObject({
      versioning_enabled: true,
      mfa_delete_enabled: false,
      has_lifecycle_configuration: true,
    });
  });

  it('records false when the bucket has no lifecycle configuration', async () => {
    const properties = await describeBucket(
      fakeClient(namedError('NoSuchLifecycleConfiguration')),
      'example-bucket'
    );

    expect(properties.has_lifecycle_configuration).toBe(false);
  });

  it('records false for an empty rules list', async () => {
    const properties = await describeBucket(fakeClient({ Rules: [] }), 'example-bucket');

    expect(properties.has_lifecycle_configuration).toBe(false);
  });

  it('fails the stage on any other lifecycle read error', async () => {
    await expect(
      describeBucket(fakeClient(namedError('AccessDenied')), 'example-bucket')
    ).rejects.toThrow('AccessDenied');
  });
});
