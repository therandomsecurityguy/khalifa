import { DynamoDBIssueRepository } from './issue-repository';
import { buildRuleQuality } from './rule-quality';
import { RuleQualityStore } from './rule-quality-store';
import { RiskRuleRunner } from './runner';
import type { RuleExecutionResult } from './types';

interface Runner {
  initialize(): Promise<void>;
  runAllRules(): Promise<RuleExecutionResult[]>;
  shutdown(): Promise<void>;
}

export interface RunSummary {
  rulesRun: number;
  issuesCreated: number;
  issuesResolved: number;
  /** Quality rows the snapshot wrote; 0 when the snapshot failed (logged, never fatal). */
  qualityRules: number;
}

interface QualitySnapshotDependencies {
  issueStore?: Pick<DynamoDBIssueRepository, 'getRuleStatusCounts'>;
  qualityStore?: Pick<RuleQualityStore, 'record'>;
  now?: () => Date;
}

// One quality row per rule, overwritten each run: the dashboard reads the
// latest snapshot instead of aggregating the whole issue table per request.
export async function recordRuleQualitySnapshot(
  dependencies: QualitySnapshotDependencies = {}
): Promise<number> {
  const issueStore = dependencies.issueStore ?? new DynamoDBIssueRepository();
  const qualityStore = dependencies.qualityStore ?? new RuleQualityStore();
  const evaluatedAt = (dependencies.now ?? (() => new Date()))().toISOString();
  const qualities = buildRuleQuality(await issueStore.getRuleStatusCounts());
  for (const quality of qualities) {
    await qualityStore.record({ ...quality, evaluatedAt });
  }
  return qualities.length;
}

export async function runOnce(
  neptuneEndpoint: string,
  createRunner: (endpoint: string) => Runner = (endpoint) => new RiskRuleRunner(endpoint),
  snapshotQuality: () => Promise<number> = recordRuleQualitySnapshot
): Promise<RunSummary> {
  if (!neptuneEndpoint.trim()) {
    throw new Error('NEPTUNE_ENDPOINT is required');
  }

  const runner = createRunner(neptuneEndpoint);
  try {
    await runner.initialize();
    const results = await runner.runAllRules();
    const errors = results.flatMap((result) =>
      (result.errors || []).map((error) => `${result.ruleId}: ${error}`)
    );

    // Best-effort: the dashboard snapshot must never fail the assessment.
    let qualityRules = 0;
    try {
      qualityRules = await snapshotQuality();
    } catch (error) {
      console.error('Rule quality snapshot failed:', error);
    }

    if (errors.length > 0) {
      throw new Error(`Risk assessment failed: ${errors.join('; ')}`);
    }

    return results.reduce<RunSummary>(
      (summary, result) => ({
        rulesRun: summary.rulesRun + 1,
        issuesCreated: summary.issuesCreated + result.issuesCreated,
        issuesResolved: summary.issuesResolved + result.issuesResolved,
        qualityRules: summary.qualityRules,
      }),
      { rulesRun: 0, issuesCreated: 0, issuesResolved: 0, qualityRules }
    );
  } finally {
    await runner.shutdown();
  }
}

export async function handler(): Promise<RunSummary> {
  return runOnce(process.env.NEPTUNE_ENDPOINT || '');
}
