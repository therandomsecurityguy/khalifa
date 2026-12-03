// A failed rotation leaves its new version labelled AWSPENDING without
// AWSCURRENT, and every later rotation fails until that label is cleared.
// Only the stage labels are read; version ids are never stored.
export function rotationPending(stages: Record<string, string[]> | undefined): boolean {
  return Object.values(stages ?? {}).some(
    (labels) =>
      Array.isArray(labels) && labels.includes('AWSPENDING') && !labels.includes('AWSCURRENT')
  );
}

// What rotates or manages a secret, from DescribeSecret or its ListSecrets
// entry. A field AWS no longer returns is cleared, so turning rotation off
// never leaves a stale function or schedule behind.
export function rotationSourceProperties(entry: {
  RotationLambdaARN?: string;
  ExternalSecretRotationRoleArn?: string;
  OwningService?: string;
  NextRotationDate?: Date;
  LastChangedDate?: Date;
}): { properties: Record<string, string>; cleared: string[] } {
  const values: Record<string, string | undefined> = {
    rotation_lambda_arn: entry.RotationLambdaARN || undefined,
    rotation_role_arn: entry.ExternalSecretRotationRoleArn || undefined,
    owning_service: entry.OwningService || undefined,
    next_rotation: isoDate(entry.NextRotationDate),
    last_changed: isoDate(entry.LastChangedDate),
  };
  const properties: Record<string, string> = {};
  const cleared: string[] = [];
  for (const [key, value] of Object.entries(values)) {
    if (value) properties[key] = value;
    else cleared.push(key);
  }
  return { properties, cleared };
}

function isoDate(value: Date | undefined): string | undefined {
  return value instanceof Date && !Number.isNaN(value.getTime()) ? value.toISOString() : undefined;
}
