import { DynamoDBDocumentClient, GetCommand, PutCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';
import { RuleQualityStore, type StoredRuleQuality } from './rule-quality-store';

const quality: StoredRuleQuality = {
  ruleId: 'RULE-005',
  open: 3,
  suppressed: 2,
  resolved: 5,
  handled: 7,
  dismissalRate: 0.286,
  corroborated: 7,
  labeled: 10,
  corroborationRate: 0.7,
  verdict: 'mixed',
  evaluatedAt: '2026-10-27T00:00:00.000Z',
};

function storeWith(send: jest.Mock) {
  return new RuleQualityStore('RuleQuality', { send } as unknown as DynamoDBDocumentClient);
}

describe('RuleQualityStore', () => {
  it('records one overwritten row per rule', async () => {
    const send = jest.fn().mockResolvedValue({});
    const store = storeWith(send);

    await store.record(quality);

    const command = send.mock.calls[0][0] as PutCommand;
    expect(command).toBeInstanceOf(PutCommand);
    expect(command.input.TableName).toBe('RuleQuality');
    expect(command.input.Item).toMatchObject({ ruleId: 'RULE-005', verdict: 'mixed' });
  });

  it('reads one rule consistently and all rules by paging the scan', async () => {
    const send = jest.fn(async (command: unknown) => {
      if (command instanceof GetCommand) return { Item: quality };
      if (command instanceof ScanCommand) {
        const exclusive = command.input.ExclusiveStartKey as { ruleId?: string } | undefined;
        return exclusive
          ? { Items: [{ ...quality, ruleId: 'RULE-018' }] }
          : { Items: [quality], LastEvaluatedKey: { ruleId: 'RULE-005' } };
      }
      throw new Error('Unexpected command');
    });
    const store = storeWith(send);

    await expect(store.get('RULE-005')).resolves.toEqual(quality);
    await expect(store.getAll()).resolves.toEqual([
      { ...quality, ruleId: 'RULE-005' },
      { ...quality, ruleId: 'RULE-018' },
    ]);
    expect((send.mock.calls[0][0] as GetCommand).input).toMatchObject({
      TableName: 'RuleQuality',
      Key: { ruleId: 'RULE-005' },
      ConsistentRead: true,
    });
    expect(send).toHaveBeenCalledTimes(3);
  });

  it('returns null for a rule without a quality row', async () => {
    const store = storeWith(jest.fn().mockResolvedValue({}));
    await expect(store.get('RULE-999')).resolves.toBeNull();
  });
});
