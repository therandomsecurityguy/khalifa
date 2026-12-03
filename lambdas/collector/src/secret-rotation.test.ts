import { rotationPending, rotationSourceProperties } from './secret-rotation';

describe('rotationPending', () => {
  it('is true when a version is AWSPENDING without AWSCURRENT', () => {
    expect(rotationPending({ v2: ['AWSPENDING'] })).toBe(true);
    expect(rotationPending({ v2: ['AWSPENDING'], v1: ['AWSPREVIOUS'] })).toBe(true);
  });

  it('is false for healthy rotations and missing stage maps', () => {
    expect(rotationPending(undefined)).toBe(false);
    expect(rotationPending({})).toBe(false);
    expect(rotationPending({ v2: ['AWSCURRENT'], v1: ['AWSPREVIOUS'] })).toBe(false);
    // A version that is both stages is a completed (or in-flight, settled)
    // rotation, not a stuck one.
    expect(rotationPending({ v2: ['AWSCURRENT', 'AWSPENDING'] })).toBe(false);
  });

  it('ignores malformed stage entries', () => {
    expect(rotationPending({ v2: undefined as never })).toBe(false);
  });
});

describe('rotationSourceProperties', () => {
  it('records the rotation source from a DescribeSecret entry', () => {
    const { properties, cleared } = rotationSourceProperties({
      RotationLambdaARN: 'arn:aws:lambda:us-east-1:111122223333:function:rot',
      OwningService: 'rds',
      NextRotationDate: new Date('2026-12-10T00:00:00Z'),
      LastChangedDate: new Date('2026-11-01T00:00:00Z'),
    });

    expect(properties).toEqual({
      rotation_lambda_arn: 'arn:aws:lambda:us-east-1:111122223333:function:rot',
      owning_service: 'rds',
      next_rotation: '2026-12-10T00:00:00.000Z',
      last_changed: '2026-11-01T00:00:00.000Z',
    });
    expect(cleared).toEqual(['rotation_role_arn']);
  });

  it('clears every field when rotation is turned off', () => {
    const { properties, cleared } = rotationSourceProperties({});
    expect(properties).toEqual({});
    expect(cleared).toEqual([
      'rotation_lambda_arn',
      'rotation_role_arn',
      'owning_service',
      'next_rotation',
      'last_changed',
    ]);
  });

  it('never emits an invalid date and clears the field instead', () => {
    const { properties, cleared } = rotationSourceProperties({
      NextRotationDate: new Date('not a date'),
    });
    expect(properties).toEqual({});
    expect(cleared).toContain('next_rotation');
  });
});
