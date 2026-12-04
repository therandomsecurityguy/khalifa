import type { Request, Response } from 'express';
import {
  buildRuleQuality,
  compareRuleQuality,
  DynamoDBIssueRepository,
  getRuleById,
  riskRules,
  RuleQualityStore,
  RULE_QUALITY_MIN_HANDLED,
  RULE_QUALITY_NOISY_DISMISSAL_RATE,
  RULE_QUALITY_RELIABLE_DISMISSAL_RATE,
  techniquesForRule,
  type RuleQuality,
  type StoredRuleQuality,
} from '@khalifa/risk-engine';
import type { RuleQualityResponse } from '../types';

const issueStore = new DynamoDBIssueRepository();
const qualityStore = new RuleQualityStore();

function publicRule(rule: (typeof riskRules)[number]) {
  return {
    id: rule.id,
    name: rule.name,
    description: rule.description,
    severityHint: rule.severityHint,
    ownerTeam: rule.ownerTeam,
    enabled: rule.enabled,
    attackTechniques: techniquesForRule(rule.id),
  };
}

export async function listRules(_req: Request, res: Response): Promise<void> {
  res.json({ rules: riskRules.map(publicRule) });
}

// Per-rule quality: the human outcome of every issue a rule ever raised. A
// suppressed issue was judged not worth fixing; a resolved one stopped
// matching. dismissalRate is the noise proxy the verdict reads. The risk run
// persists a snapshot each run; the latest one is served here. When no
// snapshot exists yet (or the store is unreadable), the same shape is
// computed live from the issue counts, bounded by the same StatusIndex reads
// the issue summary uses.
async function storedQuality(): Promise<StoredRuleQuality[] | null> {
  try {
    const rows = await qualityStore.getAll();
    return rows.length > 0 ? rows : null;
  } catch (error) {
    console.error('Error reading stored rule quality:', error);
    return null;
  }
}

export async function getRuleQuality(_req: Request, res: Response): Promise<void> {
  try {
    const stored = await storedQuality();
    const qualities: RuleQuality[] = stored
      ? [...stored].sort(compareRuleQuality)
      : buildRuleQuality(await issueStore.getRuleStatusCounts());
    const generatedAt = stored
      ? stored.reduce(
          (newest, row) => (row.evaluatedAt > newest ? row.evaluatedAt : newest),
          stored[0].evaluatedAt
        )
      : new Date().toISOString();
    const rules = qualities.map((quality) => {
      const rule = getRuleById(quality.ruleId);
      return {
        ...quality,
        name: rule?.name ?? quality.ruleId,
        ownerTeam: rule?.ownerTeam ?? '',
        severityHint: rule?.severityHint ?? null,
        enabled: rule?.enabled ?? false,
        autoTicket: rule?.autoTicketConfig?.enabled ?? false,
        // The runner gates ticketing on the stored snapshot; only a stored
        // noisy verdict holds it, so the live fallback never claims a hold.
        autoTicketGated: stored !== null && quality.verdict === 'noisy',
        inCatalogue: Boolean(rule),
      };
    });
    const body: RuleQualityResponse = {
      rules,
      thresholds: {
        minHandled: RULE_QUALITY_MIN_HANDLED,
        reliableDismissalRate: RULE_QUALITY_RELIABLE_DISMISSAL_RATE,
        noisyDismissalRate: RULE_QUALITY_NOISY_DISMISSAL_RATE,
      },
      generatedAt,
    };
    res.json(body);
  } catch (error) {
    console.error('Error building rule quality:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to build rule quality' });
  }
}

export async function getRule(req: Request<{ id: string }>, res: Response): Promise<void> {
  const rule = getRuleById(req.params.id);
  if (!rule) {
    res.status(404).json({ code: 'NOT_FOUND', message: `Unknown rule ${req.params.id}` });
    return;
  }
  res.json(publicRule(rule));
}
