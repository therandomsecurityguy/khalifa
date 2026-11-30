import type { Request, Response } from 'express';
import {
  PROPOSAL_ID_PATTERN,
  ResponseProposalStore,
  parseDecisionNote,
  parseResponseProposalFields,
} from '../services/response-proposal-store';

// Response proposals (Phase 6 §4.2): Analyst+ proposes, Admin approves or
// denies exactly once, Viewer+ reads. There is deliberately no execute
// endpoint — execution is a later, separately reviewed slice, and everything
// here records intent only. The actor always comes from the verified token.

const store = new ResponseProposalStore();

function actor(req: Request): string | null {
  return req.user?.email || req.user?.sub || null;
}

function badRequest(res: Response, message: string): void {
  res.status(400).json({ code: 'BAD_REQUEST', message });
}

function notFound(res: Response, id: string): void {
  res.status(404).json({ code: 'NOT_FOUND', message: `Response proposal not found: ${id}` });
}

export async function listResponseProposals(_req: Request, res: Response): Promise<void> {
  try {
    const { items, truncated } = await store.listProposals();
    res.json({ items, truncated });
  } catch (error) {
    console.error('Error listing response proposals:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to list response proposals' });
  }
}

export async function createResponseProposal(req: Request, res: Response): Promise<void> {
  try {
    const caller = actor(req);
    if (!caller) {
      res.status(401).json({ code: 'UNAUTHORIZED', message: 'Unknown caller' });
      return;
    }
    const body = (req.body || {}) as Record<string, unknown>;
    const parsed = parseResponseProposalFields(body);
    if ('error' in parsed) {
      badRequest(res, parsed.error);
      return;
    }
    const proposal = await store.createProposal(parsed.fields, caller);
    res.json({ proposal });
  } catch (error) {
    console.error('Error creating response proposal:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to create response proposal' });
  }
}

export async function getResponseProposal(
  req: Request<{ id: string }>,
  res: Response
): Promise<void> {
  try {
    const { id } = req.params;
    const proposal = PROPOSAL_ID_PATTERN.test(id) ? await store.getProposal(id) : null;
    if (!proposal) {
      notFound(res, id);
      return;
    }
    res.json({ proposal });
  } catch (error) {
    console.error('Error getting response proposal:', error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to get response proposal' });
  }
}

async function decide(
  req: Request<{ id: string }>,
  res: Response,
  decision: 'approved' | 'denied'
): Promise<void> {
  try {
    const caller = actor(req);
    if (!caller) {
      res.status(401).json({ code: 'UNAUTHORIZED', message: 'Unknown caller' });
      return;
    }
    const { id } = req.params;
    if (!PROPOSAL_ID_PATTERN.test(id)) {
      notFound(res, id);
      return;
    }
    const parsed = parseDecisionNote((req.body || {}) as Record<string, unknown>);
    if ('error' in parsed) {
      badRequest(res, parsed.error);
      return;
    }
    const result = await store.decideProposal(id, decision, parsed.note, caller);
    if (!result.ok) {
      if (result.reason === 'not-found') {
        notFound(res, id);
      } else {
        res.status(409).json({
          code: 'CONFLICT',
          message: 'Proposal is not awaiting a decision (already decided or expired)',
        });
      }
      return;
    }
    res.json({ proposal: result.proposal });
  } catch (error) {
    console.error(`Error recording proposal decision (${decision}):`, error);
    res.status(500).json({ code: 'INTERNAL_ERROR', message: 'Failed to record decision' });
  }
}

export async function approveResponseProposal(
  req: Request<{ id: string }>,
  res: Response
): Promise<void> {
  await decide(req, res, 'approved');
}

export async function denyResponseProposal(
  req: Request<{ id: string }>,
  res: Response
): Promise<void> {
  await decide(req, res, 'denied');
}
