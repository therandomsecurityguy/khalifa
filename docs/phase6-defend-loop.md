# Phase 6 — Defend loop: design and safety review

Status: **design for review — no code until this is accepted.** Phase 6 is the
first part of Khalifa that can act on the environment rather than describe it,
so the roadmap requires a design note and a safety review before implementation.
This document is both.

Read it as a proposal: every mechanism below has to survive the threat review in
§5 before it earns a slice, and the open questions in §7 need operator decisions
first.

## 1. Scope

Two deliverables, in this order:

1. **Near-real-time detection ingress** — detection findings reach Khalifa within
   minutes instead of at the next scheduled run, and trigger **targeted**
   re-evaluation of the affected rules and policy paths.
2. **Approval-gated response playbooks** — candidate remediations that a human
   explicitly approves, one at a time, before a narrowly scoped executor applies
   them with a full audit trail.

**Non-goals (standing):** inline blocking or prompt-injection inspection; any
action that modifies, deletes, or exfiltrates customer data; anything
unattended; anything in member accounts beyond a small, per-action-reviewed
allowlist. Khalifa stays posture + detect; the defend loop is deliberately
narrow and human-gated.

**Honesty rules that bind both halves:**

- Every surface that consumes ingress states whether it is on and which sources
  feed it — same discipline as flow logs and CloudTrail data events.
- Latency claims are bounded ("minutes while ingress is on; the next scheduled
  run otherwise") and never imply continuous coverage.
- A stopped ingress degrades to the scheduled pipeline loudly (heartbeat,
  alarms), never silently.

## 2. What already exists (this is not greenfield)

| Piece                       | Today                                                                                                                             | Reference                                                                               |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Event-driven graph updates  | Operator-wired EventBridge (CloudTrail API calls) → FIFO queue → incremental collector → graph edges + recompute signal           | `lambdas/incremental-collector/`, `OPERATIONAL.md` "Runbook: Event-triggered recompute" |
| Bounded recompute           | FIFO with dedup + `RECOMPUTE_MIN_INTERVAL_SECONDS` (default 15 min), DLQ, re-runs the policy evaluator                            | `lambdas/recompute-worker/`                                                             |
| Targeted rule execution     | The runner already runs a single rule (`runRule(rule)`) over the live graph                                                       | `packages/risk-engine/src/runner.ts`                                                    |
| Human decision records      | Access reviews: status-gated decisions (only while `active`), actor from the verified token, evidence snapshots                   | `api-service/src/services/access-review-store.ts`                                       |
| Outbound routing            | Signed webhooks, Slack/SNS sinks, severity gates                                                                                  | `packages/integrations/`                                                                |
| Machine identities          | Scoped service tokens (viewer/analyst, expiring, revocable)                                                                       | `api-service/src/services/service-token-store.ts`                                       |
| Quality gate                | Auto-ticketing gated on `/rules/quality`; calibration evidence required for scoring changes                                       | `packages/risk-engine/src/rule-quality.ts`                                              |
| Remediation extension point | `RemediationAction` interface exists and is **unused**; it needs the approval/audit machinery around it before any implementation | `packages/integrations/src/types.ts`                                                    |

The key inherited property: **the operator wires the event source** (there is no
Khalifa-managed EventBridge rule today; the queue policy trusts
`events.amazonaws.com` under a `SourceAccount` condition and the runbook explains
the rule). Phase 6 keeps that model — Khalifa ships the consumer, validation, and
the coverage statements, and never silently widens IAM to create its own feed.

## 3. Part 1 — Near-real-time detection ingress

### 3.1 Sources (v1)

| Source                             | Why                                                                                                | Wiring                                                                                                                                       |
| ---------------------------------- | -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| **Security Hub findings imported** | Aggregated detector output; the publication reference Khalifa already understands                  | EventBridge in the Security Hub **admin (audit) account** → Khalifa queue (cross-account queue policy bound to the audit account + rule ARN) |
| **GuardDuty findings**             | First-party detector signal, finer latency than Security Hub aggregation                           | Same pattern, hub account                                                                                                                    |
| **CloudTrail API calls**           | Already live for collectors; extended here only as a _trigger_ for rule re-runs on the same events | Existing pattern                                                                                                                             |

Config/Health change events are candidates later; the envelope validation below
is source-agnostic and each source is enabled individually.

### 3.2 Architecture (v1)

```
audit/member account (operator-wired)
  EventBridge rule(s) ──▶ detection-ingress queue (FIFO, SourceAccount+SourceArn
                                                 bound, DLQ, encrypted)
                              │
                              ▼
                        ingress worker (bounded)
                        · validate envelope (source allowlist, size, account
                          within collection scope)
                        · dedup by finding id + updatedAt (FIFO dedup id)
                        · map finding → affected resources (graph ids)
                        · enqueue targeted work: rule ids + resource ids
                              │
                              ▼
                        targeted evaluation
                        · runner.runRule for affected rules (single-rule runs
                          already exist); resource narrowing is an optimization
                          on top, not a correctness requirement
                        · existing recompute queue for escalation-bearing IAM
                          events, unchanged
```

Deliberate properties:

- **Everything is bounded**: envelope size caps, per-run batch caps, the
  existing 15-minute recompute floor, and a per-source rate ceiling. A finding
  storm cannot become a rule-run storm.
- **Dedup is idempotent**: FIFO deduplication on `findingId#updatedAt`, so a
  redelivered event re-runs at most the same bounded work.
- **Mapping is conservative**: unmappable findings are counted and logged, not
  guessed at; a finding whose resources are not in the graph pages "not in
  graph" coverage rather than creating phantom issues.
- **Failure is visible**: DLQ depth alarms, a worker heartbeat metric, and an
  ingestion-lag metric; the scheduled pipeline remains the floor, so worst-case
  behavior equals today's.

### 3.3 Permissions (least privilege, per the AGENTS.md gates)

- The ingress worker needs **no new read of Security Hub**: findings arrive via
  events. It reads only the graph (existing read paths) and writes queue
  messages.
- The queue policy is bound to the audit account **and** the specific rule ARNs
  the operator creates; no wildcard principals.
- Creating cross-account EventBridge rules and their IAM/queue policy additions
  is an operator step documented in a runbook (and, per AGENTS.md §1.1, IAM
  widening requires explicit confirmation — the runbook is where the operator
  confirms it).

### 3.4 Coverage statements (the honesty contract)

- `/issues`, `/attack-paths/*`, and `/ai/shadow` gain an `ingress` block
  (`{ enabled, sources, lastEventAt, lagSeconds }`) sourced from the worker's
  heartbeat — the same pattern as the shadow-AI coverage block.
- The docs state the fallback: with ingress off, evaluation happens at the
  scheduled cadence and nothing about the data is wrong — just later.

### 3.5 Slices

| Slice | Content                                                                                              | Gate                                          |
| ----- | ---------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| 6a-1  | Terraform queue + ingress worker skeleton that validates envelopes and **counts only** (shadow mode) | No behavior change to issues; metrics visible |
| 6a-2  | Finding→resource mapping + targeted rule re-run enqueue                                              | Needs the mapping review (§5 items 1–3)       |
| 6a-3  | Coverage statements in API/UI + OPERATIONAL runbook for wiring the EventBridge rules                 | Operator runbook reviewed                     |

Implementation note (2026-11-29): 6a-2 shipped in two reviewed halves — the
read-only mapping (counters, caps, collection-lag measurement) and then the
targeted re-run queue + bounded consumer (`RiskRuleRunner.runRules` with the
scheduled run's context, a minimum interval, redeliver-on-skip, DLQ) for
findings **already collected**. A not-yet-collected finding is counted
(`rule018Hints`) but not runnable, and a targeted collection trigger is
deliberately not built; the `findingsInGraph` / `runnableFindings` counters
decide whether it is needed. 6a-3 shipped the heartbeat + `ingress` coverage
statements on `/issues`, `/attack-paths/*` and `/ai/shadow` (API and UI), so
every consuming surface states whether ingress is on.

Implementation note (2026-11-30): 6b-1 shipped — `/response-proposals` with
Admin-only single-use approve/deny, mandatory expiry, status history, and no
execute path at all, plus the reviewed UI (list, propose form, detail with
Admin-gated decisions and the no-executor statement on the surface). **No
executor exists or will exist for any action until its own design note is
merged and the §7 operator decisions (approval model, action appetite, caps,
alerting) are answered**; until then approvals record intent only and expire.

## 4. Part 2 — Approval-gated response playbooks

### 4.1 Principles (non-negotiable)

1. **No action without a recorded human approval.** Proposals are rows, not
   emails, links, or chat messages; approvals are single-use and expire.
2. **Approval authorizes; execution verifies.** The executor re-checks, at
   execution time, that the target still matches the proposal (freshness): a
   key that was rotated, a rule that was deleted, or a resource that changed
   account between approval and execution fails closed.
3. **Approve ≠ execute.** The approver never triggers execution directly;
   a worker consumes approved proposals under caps. This kills double-execute
   and approval-replay classes outright.
4. **Shadow first.** Every action ships disabled, then proposals-only for a
   review window (`verify-proposal` mode), then execution behind a kill switch.
5. **Each action is its own review.** The catalogue below lists candidates; no
   candidate is implemented until its own design note (exact IAM action, dry
   run, post-verify, rollback, caps) is merged and reviewed.

### 4.2 Proposal lifecycle and data model

`ResponseProposals` table (stated fields, bounded, actor from the verified
token — the registry pattern):

```
id (ulid), ruleId?, issueId?, action, target {accountId, resourceArn, params},
status: proposed → approved | denied | expired → executing → succeeded | failed,
requestedBy, requestedAt, reason, expiresAt,
approvedBy?, approvedAt?, approvalNote?,
executedAt?, result?, rollbackNote?, statusHistory[]
```

- `POST /response-proposals` (Analyst+ proposes), `POST .../:id/approve|deny`
  (**Admin only**, with note), `GET` list/detail (Viewer+). Execution is
  worker-driven; there is no public "execute" endpoint.
- Expiry is mandatory (like risk acceptance): an unapproved proposal dies,
  never waits forever. Status gates mirror access reviews: only `approved`
  and unexpired proposals are executable.

### 4.3 Candidate actions (v1 shortlist — each needs its own note)

| Action                                 | Primitive                                               | Rollback                            | Notes                                                       |
| -------------------------------------- | ------------------------------------------------------- | ----------------------------------- | ----------------------------------------------------------- |
| Notify owners                          | existing sinks                                          | n/a                                 | already exists; the proposal UI adds process around it      |
| Draft remediation PR                   | open a PR in the operator's IaC repo                    | close PR                            | **new network egress** with a scoped token — its own review |
| Deactivate one IAM access key          | `iam:UpdateAccessKey` (Inactive) on the exact key       | re-activate                         | the canonical first mutating action; dry-run + post-verify  |
| Revoke role sessions                   | `iam`/STS `RevokeSessions` equivalent on the exact role | none needed (access re-establishes) | bounded blast radius                                        |
| Remove one security-group ingress rule | `ec2:RevokeSecurityGroupIngress` for the exact rule     | re-add the captured rule            | requires capturing the rule in the proposal                 |
| Apply S3 Public Access Block           | `s3:PutPublicAccessBlock` on the exact bucket           | previous state captured             | config-level, reversible                                    |

**Excluded outright:** data-plane anything, identity/user deletion, SCPs,
KMS/key deletion, cross-account actions outside the collection scope, and any
action without a captured rollback state.

### 4.4 Caps and blast-radius limits

- Per-action caps (e.g., ≤ N keys deactivated per account per day), global
  execution concurrency, and a kill switch per action and globally.
- Executor IAM: one role per target account, trusted only by the executor
  principal with an external-ID style condition, holding only the actions in
  the catalogue (added per action, explicitly, never a managed policy).

## 5. Safety review — threats against the defend loop itself

The loop is an attack surface: an adversary who can steer it can use Khalifa as
a weapon. Each threat gets its mitigation as a **requirement**, not a note.

1. **Weaponized remediation (availability).** An attacker who can propose (or
   a compromised Analyst identity) floods destructive proposals, or the
   approval UI makes bulk approval easy. Mitigations: Admin-only approval,
   one-proposal-at-a-time UI (no bulk approve), per-action daily caps, expiry,
   proposal rate limits, and a dry-run that never mutates.
2. **Forged or replayed approval.** Mitigations: approvals are server-side
   rows; single-use status transitions (`approved` → `executing` is a
   conditional write); execution re-validates freshness; no approval carries
   authority in a link or token.
3. **Confused deputy across accounts.** The executor could be talked into acting
   on an account it was not scoped for. Mitigations: per-account executor roles
   with exact trust, action targets pinned in the proposal, account must be in
   the collection scope, and post-execution verification that the intended
   resource (not a look-alike) changed.
4. **Stale evidence executes.** A proposal approved against yesterday's graph
   may be wrong today (resource re-created, ownership moved). Mitigation:
   proposals carry an evidence snapshot (issue id, resource fingerprint);
   execution refuses when the fingerprint no longer matches.
5. **Ingress spoofing (Part 1).** A forged event triggers evaluation work or
   injection into the graph. Mitigations: queue policy bound to source account
   - rule ARN; envelope schema validation; events are **triggers only** — they
     never write graph data directly (the collector re-reads the resource from
     the APIs before mutating the graph).
6. **The approver's identity is the weakest link.** Mitigations: Admin floor
   joined to the deployment's IdP (MFA at Cognito/Access), actor recorded from
   the verified token, audit rows immutable, and every executed action emits a
   webhook event so external monitoring sees it.
7. **Scope creep by convenience.** The most likely real-world failure is adding
   a ninth action because "it's just one more API call". Mitigation: §4.1(5) —
   each action's own design note is a hard gate; this document's catalogue is
   the ceiling, not a floor.

**Required tests before any executor ships:** conditional status transitions
(no double-execute), freshness-failure paths, caps enforced, dry-run mutates
nothing (assertion against a fake AWS client), and an end-to-end proposal →
approve → execute → verify against a dev account with rollback.

## 6. Sequencing and gates

1. This document reviewed and accepted, §7 answered.
2. 6a-1 … 6a-3 (ingress), each merged behind its gate.
3. 6b-1: proposals + approval API/UI in shadow mode (no executors exist yet).
4. 6b-2+: one action at a time, each with its own design note, then dry-run,
   then enabled behind a kill switch.
5. No slice may enable an executor and an ingress source in the same change —
   one moving part per review.

## 7. Open questions (operator decisions required)

1. **Which sources first** — Security Hub only, or GuardDuty too? (Determines
   the audit-account wiring runbook.)
2. **Approval model** — Admin-only sufficient, or a second approver (two-person
   rule) for mutating actions?
3. **Action appetite** — is the §4.3 shortlist right? Anything you would strike
   or add (each still needs its own note)?
4. **Caps** — concrete daily limits per action/account you would accept.
5. **Snippet-PR egress** — which repository, and is a scoped bot token
   acceptable for draft PRs?
6. **Alerting for executions** — which channel receives the "action executed"
   events, and who is paged?

### Answers (given 2026-11-30)

1. **Sources**: Security Hub only for now (GuardDuty is a later ingress
   decision, independent of executors).
2. **Approval model**: Admin-only, single-use — as built in 6b-1; a
   different-person or two-Admin rule can be revisited per action as blast
   radius grows.
3. **Action appetite**: the §4.3 shortlist stands, nothing struck;
   **`deactivate-iam-access-key` is the first action**, with its design note at
   [`docs/phase6-action-deactivate-iam-access-key.md`](phase6-action-deactivate-iam-access-key.md).
4. **Caps**: ≤5 executions per account per 24 h, ≤20 per 24 h globally,
   execution concurrency 1, per-action + global kill switches, dry-run until
   the operator flips execution on.
5. **Snippet-PR egress**: still open; it only matters when the
   `draft-remediation-pr` action gets its own note.
6. **Alerting**: the existing issues SNS topic; the operator is the page.
