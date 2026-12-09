import { GetCommand, PutCommand, ScanCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import {
  hashServiceSecret,
  isServiceTokenExpired,
  isServiceTokenRevoked,
  mapServiceTokenRecord,
  parseServiceToken,
  parseServiceTokenInput,
  serviceSecretMatches,
  ServiceTokenStore,
} from '../services/service-token-store';

const UUID = '11111111-2222-3333-4444-555555555555';
// A hex-letter UUID, so the uppercase rejection below actually changes bytes.
const LETTER_UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const SECRET = 'a'.repeat(64);

describe('parseServiceToken', () => {
  it('splits a well-formed token into id and secret', () => {
    expect(parseServiceToken(`khalifa_${UUID}_${SECRET}`)).toEqual({ id: UUID, secret: SECRET });
  });

  it.each([
    [''],
    ['Bearer x'],
    [`khalifa_${UUID}`],
    [`khalifa_not-a-uuid_${SECRET}`],
    [`khalifa_${UUID}_short`],
    [`khalifa_${UUID}_${'z'.repeat(64)}`],
    [`khalifa_${LETTER_UUID.toUpperCase()}_${SECRET}`],
  ])('rejects %j', (token) => {
    expect(parseServiceToken(token)).toBeNull();
  });
});

describe('secret hashing', () => {
  it('hashes deterministically and compares in constant time', () => {
    const hash = hashServiceSecret(SECRET);

    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hashServiceSecret(SECRET)).toBe(hash);
    expect(serviceSecretMatches(SECRET, hash)).toBe(true);
    expect(serviceSecretMatches('b'.repeat(64), hash)).toBe(false);
    // A malformed stored hash must not throw; it simply fails to match.
    expect(serviceSecretMatches(SECRET, 'not-a-hash')).toBe(false);
  });
});

describe('parseServiceTokenInput', () => {
  it('applies the least-privilege defaults', () => {
    expect(parseServiceTokenInput({ name: ' ci pipeline ' })).toEqual({
      input: { name: 'ci pipeline', role: 'viewer', expiresInDays: 30 },
    });
  });

  it('accepts an analyst token with a custom expiry', () => {
    expect(parseServiceTokenInput({ name: 'sync', role: 'analyst', expiresInDays: 90 })).toEqual({
      input: { name: 'sync', role: 'analyst', expiresInDays: 90 },
    });
  });

  it.each([
    [{}, 'name is required'],
    [{ name: 'x'.repeat(121) }, 'name is required'],
    [{ name: 'x', role: 'admin' }, 'role must be one of'],
    [{ name: 'x', expiresInDays: 0 }, 'expiresInDays must be an integer between 1 and 90'],
    [{ name: 'x', expiresInDays: 91 }, 'expiresInDays must be an integer between 1 and 90'],
    [{ name: 'x', expiresInDays: 1.5 }, 'expiresInDays must be an integer between 1 and 90'],
  ])('rejects %j with a named-field message', (body, message) => {
    const parsed = parseServiceTokenInput(body as Record<string, unknown>);

    expect('error' in parsed && parsed.error).toContain(message);
  });
});

describe('mapServiceTokenRecord', () => {
  it('maps metadata and drops unknown roles to viewer', () => {
    const record = mapServiceTokenRecord({
      id: UUID,
      name: 'ci',
      role: 'superuser',
      createdAt: '2026-11-01T00:00:00.000Z',
      createdBy: 'admin@example.com',
      expiresAt: '2026-12-01T00:00:00.000Z',
      lastUsedAt: null,
      revokedAt: '2026-11-05T00:00:00.000Z',
    });

    expect(record).toEqual({
      id: UUID,
      name: 'ci',
      role: 'viewer',
      createdAt: '2026-11-01T00:00:00.000Z',
      createdBy: 'admin@example.com',
      expiresAt: '2026-12-01T00:00:00.000Z',
      lastUsedAt: null,
      revokedAt: '2026-11-05T00:00:00.000Z',
    });
  });

  it('degrades a malformed row to safe defaults', () => {
    const record = mapServiceTokenRecord({ id: 'x', lastUsedAt: 7 });

    expect(record).toMatchObject({ name: '', role: 'viewer', expiresAt: '', lastUsedAt: null });
  });
});

describe('service-token state checks', () => {
  it('treats a malformed or empty expiry as expired, never as permanent', () => {
    const now = Date.parse('2026-11-27T00:00:00.000Z');
    expect(isServiceTokenExpired('', now)).toBe(true);
    expect(isServiceTokenExpired('garbage', now)).toBe(true);
    expect(isServiceTokenExpired('2026-12-01T00:00:00.000Z', now)).toBe(false);
    expect(isServiceTokenExpired('2026-11-01T00:00:00.000Z', now)).toBe(true);
    // The exact expiry instant counts as expired.
    expect(isServiceTokenExpired('2026-11-27T00:00:00.000Z', now)).toBe(true);
  });

  it('treats any non-null revocation marker as revoked', () => {
    expect(isServiceTokenRevoked(undefined)).toBe(false);
    expect(isServiceTokenRevoked(null)).toBe(false);
    expect(isServiceTokenRevoked('2026-11-01T00:00:00.000Z')).toBe(true);
    // A malformed marker (a number, an object) still counts.
    expect(isServiceTokenRevoked(123)).toBe(true);
    expect(isServiceTokenRevoked({ at: 'x' })).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Store I/O. The on-disk conditions are what make revocation and last-use
// stamping work, so this fake evaluates the actual condition expressions
// against item states (absent / NULL / set) with DynamoDB's semantics:
// attribute_not_exists matches only a MISSING attribute, never a NULL one.
// That distinction is the revocation bug this pins: placeholder NULLs written
// at creation made attribute_not_exists false forever, so revokeToken silently
// returned false and markUsed never stamped.
// ---------------------------------------------------------------------------

type Item = Record<string, unknown>;

class ConditionalCheckFailed extends Error {
  constructor() {
    super('The conditional request failed');
    this.name = 'ConditionalCheckFailedException';
  }
}

function missing(item: Item, name: string): boolean {
  return !(name in item) || item[name] === undefined;
}

function splitTopLevel(expression: string, separator: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < expression.length; i++) {
    const char = expression[i];
    if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    else if (depth === 0 && expression.startsWith(separator, i)) {
      parts.push(expression.slice(start, i));
      i += separator.length - 1;
      start = i + 1;
    }
  }
  parts.push(expression.slice(start));
  return parts;
}

function stripOuterParens(expression: string): string {
  let value = expression.trim();
  while (value.startsWith('(') && value.endsWith(')')) {
    let depth = 0;
    let wraps = true;
    for (let i = 0; i < value.length; i++) {
      if (value[i] === '(') depth += 1;
      else if (value[i] === ')') {
        depth -= 1;
        if (depth === 0 && i !== value.length - 1) {
          wraps = false;
          break;
        }
      }
    }
    if (!wraps) break;
    value = value.slice(1, -1).trim();
  }
  return value;
}

function evaluateCondition(
  expression: string,
  item: Item,
  values: Record<string, unknown>
): boolean {
  const evaluate = (fragment: string): boolean => {
    const expression = stripOuterParens(fragment.trim());
    const orParts = splitTopLevel(expression, ' OR ');
    if (orParts.length > 1) return orParts.some(evaluate);
    const andParts = splitTopLevel(expression, ' AND ');
    if (andParts.length > 1) return andParts.every(evaluate);
    const predicate = expression;
    const attribute = /^(attribute_not_exists|attribute_exists)\((\w+)\)$/.exec(predicate);
    if (attribute) {
      const absent = missing(item, attribute[2]);
      return attribute[1] === 'attribute_not_exists' ? absent : !absent;
    }
    const type = /^attribute_type\((\w+), (:\w+)\)$/.exec(predicate);
    if (type) {
      const expected = values[type[2]];
      if (item[type[1]] === null) return expected === 'NULL';
      if (typeof item[type[1]] === 'string') return expected === 'S';
      if (typeof item[type[1]] === 'number') return expected === 'N';
      return false;
    }
    const comparison = /^(\w+) < (:\w+)$/.exec(predicate);
    if (comparison) {
      const left = item[comparison[1]];
      const right = values[comparison[2]];
      return typeof left === 'string' && typeof right === 'string' && left < right;
    }
    throw new Error(`unsupported condition fragment: ${predicate}`);
  };
  return evaluate(stripOuterParens(expression));
}

class FakeDynamoDB {
  readonly items = new Map<string, Item>();

  async send(command: unknown): Promise<unknown> {
    if (command instanceof PutCommand) {
      const input = command.input;
      this.items.set(input.Item!.id as string, structuredClone(input.Item as Item));
      return {};
    }
    if (command instanceof GetCommand) {
      const item = this.items.get(command.input.Key!.id as string);
      return item ? { Item: structuredClone(item) } : {};
    }
    if (command instanceof ScanCommand) {
      return { Items: [...this.items.values()].map((item) => structuredClone(item)) };
    }
    if (command instanceof UpdateCommand) {
      const input = command.input;
      const id = input.Key!.id as string;
      const item = this.items.get(id) ?? {};
      const values = (input.ExpressionAttributeValues ?? {}) as Record<string, unknown>;
      if (
        input.ConditionExpression &&
        !evaluateCondition(input.ConditionExpression, item, values)
      ) {
        throw new ConditionalCheckFailed();
      }
      const set = /^SET\s+(.+)$/i.exec(input.UpdateExpression!.trim());
      if (!set) throw new Error(`unsupported update: ${input.UpdateExpression}`);
      for (const assignment of set[1].split(',')) {
        const [path, placeholder] = assignment.trim().split(/\s*=\s*/);
        const key = path.split('.').pop()!;
        this.items.set(id, item);
        item[key] = values[placeholder];
      }
      return {};
    }
    throw new Error('unsupported command');
  }
}

function fakeStore(): { store: ServiceTokenStore; fake: FakeDynamoDB } {
  const store = new ServiceTokenStore('TestTokens');
  const fake = new FakeDynamoDB();
  (store as unknown as { docClient: FakeDynamoDB }).docClient = fake;
  return { store, fake };
}

describe('ServiceTokenStore condition semantics', () => {
  it('creates rows without null placeholders, so attribute_not_exists works', async () => {
    const { store, fake } = fakeStore();
    const { record } = await store.createToken(
      { name: 'ci', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );

    const item = fake.items.get(record.id)!;
    expect('revokedAt' in item).toBe(false);
    expect('lastUsedAt' in item).toBe(false);
    // The returned record still carries the mapped nulls.
    expect(record.revokedAt).toBeNull();
    expect(record.lastUsedAt).toBeNull();
  });

  it('revokes a fresh token, and verification then rejects it', async () => {
    const { store, fake } = fakeStore();
    const { token, record } = await store.createToken(
      { name: 'ci', role: 'analyst', expiresInDays: 1 },
      'admin@example.com'
    );
    expect(await store.verifyToken(token)).toMatchObject({ role: 'analyst' });

    await expect(store.revokeToken(record.id)).resolves.toBe(true);
    expect(typeof fake.items.get(record.id)!.revokedAt).toBe('string');
    await expect(store.verifyToken(token)).resolves.toBeNull();
  });

  it('revokes a legacy row whose revokedAt is null (pre-fix shape)', async () => {
    const { store, fake } = fakeStore();
    const { record } = await store.createToken(
      { name: 'legacy', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );
    // What a row created before this fix looks like in DynamoDB.
    const item = fake.items.get(record.id)!;
    item.revokedAt = null;
    item.lastUsedAt = null;

    await expect(store.revokeToken(record.id)).resolves.toBe(true);
    expect(typeof fake.items.get(record.id)!.revokedAt).toBe('string');
  });

  it('reports a second revoke as false and keeps the first timestamp', async () => {
    const { store, fake } = fakeStore();
    const { record } = await store.createToken(
      { name: 'ci', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );

    await expect(store.revokeToken(record.id)).resolves.toBe(true);
    const first = fake.items.get(record.id)!.revokedAt;
    await expect(store.revokeToken(record.id)).resolves.toBe(false);
    expect(fake.items.get(record.id)!.revokedAt).toBe(first);
  });

  it('stamps lastUsedAt on verification, including on a legacy null row', async () => {
    const { store, fake } = fakeStore();
    const { token, record } = await store.createToken(
      { name: 'ci', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );
    fake.items.get(record.id)!.lastUsedAt = null; // legacy shape

    await expect(store.verifyToken(token)).resolves.not.toBeNull();
    expect(typeof fake.items.get(record.id)!.lastUsedAt).toBe('string');

    // Inside the throttle window the stamp is not rewritten.
    const stamped = fake.items.get(record.id)!.lastUsedAt;
    await store.verifyToken(token);
    expect(fake.items.get(record.id)!.lastUsedAt).toBe(stamped);
  });

  it('rejects an expired token even while the row exists', async () => {
    const { store, fake } = fakeStore();
    const { token, record } = await store.createToken(
      { name: 'ci', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );
    fake.items.get(record.id)!.expiresAt = '2020-01-01T00:00:00.000Z';

    await expect(store.verifyToken(token)).resolves.toBeNull();
  });

  it('does not create a phantom row when the token id is gone', async () => {
    const { store, fake } = fakeStore();
    const { record } = await store.createToken(
      { name: 'ci', role: 'viewer', expiresInDays: 1 },
      'admin@example.com'
    );
    fake.items.delete(record.id);

    await expect(store.revokeToken(record.id)).resolves.toBe(false);
    expect(fake.items.has(record.id)).toBe(false);
  });
});
