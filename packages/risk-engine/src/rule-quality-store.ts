import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';
import type { RuleQuality } from './rule-quality';

/**
 * Current per-rule quality, one row per rule, overwritten by each run's
 * calibration snapshot (history lives in the posture trends; this table is
 * the latest published state the dashboard reads).
 */
export interface StoredRuleQuality extends RuleQuality {
  /** When the run persisted this snapshot. */
  evaluatedAt: string;
}

export class RuleQualityStore {
  private docClient: DynamoDBDocumentClient;
  private tableName: string;

  constructor(
    tableName: string = process.env.RULE_QUALITY_TABLE || 'RuleQuality',
    docClient?: DynamoDBDocumentClient
  ) {
    this.tableName = tableName;
    this.docClient =
      docClient ??
      DynamoDBDocumentClient.from(
        new DynamoDBClient({ region: process.env.AWS_REGION || 'us-east-1' })
      );
  }

  async record(quality: StoredRuleQuality): Promise<void> {
    await this.docClient.send(new PutCommand({ TableName: this.tableName, Item: { ...quality } }));
  }

  async get(ruleId: string): Promise<StoredRuleQuality | null> {
    const result = await this.docClient.send(
      new GetCommand({
        TableName: this.tableName,
        Key: { ruleId },
        ConsistentRead: true,
      })
    );
    return (result.Item as StoredRuleQuality | undefined) ?? null;
  }

  // The table holds one small row per rule; a paged scan is the cheapest way
  // to publish all of them at once.
  async getAll(): Promise<StoredRuleQuality[]> {
    const qualities: StoredRuleQuality[] = [];
    let startKey: Record<string, unknown> | undefined;
    do {
      const result = await this.docClient.send(
        new ScanCommand({ TableName: this.tableName, ExclusiveStartKey: startKey })
      );
      for (const raw of result.Items ?? []) qualities.push(raw as StoredRuleQuality);
      startKey = result.LastEvaluatedKey;
    } while (startKey);
    return qualities.sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  }
}
