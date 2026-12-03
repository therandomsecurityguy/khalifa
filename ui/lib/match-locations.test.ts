import { assetLocations } from './match-locations';

const stored = (locations: unknown) =>
  typeof locations === 'string' ? locations : JSON.stringify(locations);

describe('assetLocations', () => {
  it('links each S3 object key to the S3 console, encoded', () => {
    const result = assetLocations(
      'arn:aws:s3:::example-scan-results',
      stored([
        { ref: 'reports/a b&c.json', piiTypes: ['high_entropy_secret'], count: 12 },
        { ref: 'exports/users.csv', piiTypes: ['ssn'], count: 2, findingId: 'abc123' },
      ])
    );

    expect(result).toEqual({
      resourceArn: 'arn:aws:s3:::example-scan-results',
      kind: 'object',
      locations: [
        {
          ref: 'reports/a b&c.json',
          dataTypes: ['High-entropy secret'],
          count: 12,
          href: 'https://s3.console.aws.amazon.com/s3/object/example-scan-results?prefix=reports%2Fa%20b%26c.json',
        },
        {
          ref: 'exports/users.csv',
          dataTypes: ['US Social Security number'],
          count: 2,
          macieFindingId: 'abc123',
          href: 'https://s3.console.aws.amazon.com/s3/object/example-scan-results?prefix=exports%2Fusers.csv',
        },
      ],
    });
  });

  it('links Lambda variable names to the function configuration', () => {
    const result = assetLocations(
      'arn:aws:lambda:us-west-2:940482418479:function:scep-bridge',
      stored([{ ref: 'OKTA_SECRET', piiTypes: ['saas_api_token'], count: 1 }])
    );

    expect(result?.kind).toBe('variable');
    expect(result?.locations[0].href).toBe(
      'https://us-west-2.console.aws.amazon.com/lambda/home?region=us-west-2#/functions/scep-bridge?tab=configure'
    );
  });

  it('drops malformed, disguised or oversized entries and never trusts stored text as a URL', () => {
    const result = assetLocations(
      'arn:aws:s3:::bucket-one',
      stored([
        { ref: 'ok.txt', piiTypes: ['email'], count: 1, findingId: 'javascript:alert(1)' },
        { ref: 'invoice‮txt.exe', piiTypes: ['email'], count: 1 },
        { ref: 'line\nbreak', piiTypes: ['email'], count: 1 },
        { ref: 'x'.repeat(1025), piiTypes: ['email'], count: 1 },
        { ref: 'zero.txt', piiTypes: ['email'], count: 0 },
        { ref: 42, piiTypes: ['email'], count: 1 },
        null,
      ])
    );

    expect(result?.locations).toEqual([expect.objectContaining({ ref: 'ok.txt', count: 1 })]);
    expect(result?.locations[0]).not.toHaveProperty('macieFindingId');
    expect(assetLocations('arn:aws:s3:::bucket-two', 'not json')).toBeNull();
    expect(assetLocations('arn:aws:s3:::bucket-three', stored({ ref: 'not an array' }))).toBeNull();
    expect(assetLocations('arn:aws:s3:::bucket-four', '[]')).toBeNull();
  });

  it('shows no link for a resource it cannot parse', () => {
    expect(
      assetLocations('arn:aws:rds:us-west-2:1:db:x', stored([{ ref: 'a', count: 1 }]))
    ).toBeNull();
  });
});
