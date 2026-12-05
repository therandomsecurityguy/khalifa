# Phase 6 — Action design note: deactivate one IAM access key

Status: **design for review — the §4.1(5) hard gate. No implementation until this
is merged.** This is the first executor of the defend loop
([`docs/phase6-defend-loop.md`](phase6-defend-loop.md)), and the only mutating
surface Khalifa would have. Everything here is scoped to one action on one
resource; the catalogue's other actions each get their own note.

Operator decisions this note implements (given 2026-11-30, recorded in the
defend-loop doc's §7):

- **Approval model**: Admin-only, single-use — the model already shipped in 6b-1.
- **First action**: `deactivate-iam-access-key`.
- **Caps**: ≤5 executions per account per 24 h, ≤20 globally per 24 h,
  execution concurrency 1, per-action + global kill switches, dry-run until the
  operator flips execution on.
- **Alerting**: the existing issues SNS topic; the operator is the page.

## 1. What it does, and what it cannot do

On an **approved, unexpired** `deactivate-iam-access-key` proposal, the executor
calls exactly one mutating API:

```
iam:UpdateAccessKey { UserName: <from the target>, AccessKeyId: <from the target>, Status: 'Inactive' }
```

Nothing else. Explicitly **not** in scope, now or by accident: deleting or
creating users/keys, changing policies or trusts, touching resources other than
the named key, acting anywhere outside the proposal's `target.accountId`, and
any automatic rollback (manual, see §8).

## 2. Target contract (grounded in the graph the proposal came from)

The proposal's `target` is:

- `accountId` — 12-digit member (or home) account; must be in the collection
  scope.
- `resourceArn` — the key's synthetic graph id, exactly as the collector writes
  it: `arn:aws:iam::<account>:user/<userName>/access-key/<AccessKeyId>`
  (`lambdas/collector/src/iam-posture.ts`). The executor derives `userName`
  (path-aware: everything after `user/`, which may contain `/`) and
  `accessKeyId` from this ARN and refuses any other shape.
- `params` (optional, flat strings): the single honored parameter is
  `allowLastActiveKey: 'true'` (see §6). Unknown params are ignored.

## 3. Execution flow

The executor is a worker, never an endpoint: **approve ≠ execute** by
architecture. It polls the `response-proposals` table every
`RESPONSE_EXECUTOR_POLL_SECONDS` (default 30 s, batch ≤10) for
`status = approved AND action = deactivate-iam-access-key`.

Per proposal, in `execute` mode:

1. **Claim (atomic, single-use)**: conditional write
   `status = approved AND expiresAt > now → executing` with a status-history
   entry (`by: response-executor`). Two workers racing produce exactly one
   claim; a lost race skips. Expired approvals derive `expired` and are never
   claimed.
2. **Assume the target account's role** (see §7) and immediately verify the
   assumed identity: `sts:GetCallerIdentity()` must report exactly
   `target.accountId`, else abort closed (confused-deputy guard, §5.3 of the
   defend-loop doc).
3. **Live freshness check** (never trust the graph or an earlier verification):
   - `iam:ListAccessKeys(userName)` shows the key **exists and is `Active`**;
   - `iam:GetAccessKeyLastUsed(accessKeyId)` reports the same `userName` (ties
     the key id to the user, so a look-alike fails);
   - the last-active-key guard in §6 passes.
     Any failure → **`failed`** with the reason in `result` (fail closed: the
     approval is consumed, and the operator re-proposes if still warranted).
4. **Mutate**: `iam:UpdateAccessKey(..., Status: 'Inactive')` on the exact key.
5. **Post-verify**: re-read `ListAccessKeys(userName)` and confirm the key is
   `Inactive`. Three outcomes are recorded distinctly:
   - key now `Inactive` → **`succeeded`**, `result.verified: true`;
   - key still `Active` → **`failed`** (`result: mutation did not take effect`);
   - the re-read cannot be made → **`succeeded`** with
     `result.verification: 'unavailable'` plus a distinct alert — the mutation
     was acknowledged by IAM, so calling it failed would be dishonest, but the
     gap is flagged loudly rather than hidden.
6. **Alert** (§9) on every terminal outcome, then record `executedAt`, `result`
   (account, ARN, key id, status before/after, last-used snapshot, timestamps)
   and `rollbackNote` (§8) in the same write.

`verify` mode runs steps 2–3 (and, before the member roles exist, the
graph-based pre-checks of §4) but **never claims to `executing` and never
mutates**: it records `verifiedAt` + `verification { outcome: ready|blocked,
reasons, checkedAt, source: 'graph'|'live' }` once per proposal and logs.
`off` renders no worker at all.

## 4. Rollout (each step is a separate slice/PR)

| Slice | Content                                                                                                | Gate                                                      |
| ----- | ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| 6b-2a | This note                                                                                              | Operator answers (done) + review                          |
| 6b-2b | `response-executor` worker in `verify` mode, **graph-only** pre-checks (Neptune read; zero member IAM) | No mutation code deployed; verification records visible   |
| 6b-2c | Live freshness, mutation, post-verify, caps, alerting, member-role template + hub role, `execute` mode | Required tests (§10) pass; operator confirms IAM at apply |

The Deployment ships at `mode: verify`; the operator runs a review window on
real proposals, then flips `responseExecutor.mode: execute`. Reverting `mode`
to `verify`/`off` (values + rollout restart) is the kill switch; a proposal
already in `executing` during a flip is finished or failed by the same worker
instance, never orphaned.

Implementation note (2026-11-30): **6b-2b shipped** — the worker exists in
verify mode with graph-only pre-checks (`ready`/`blocked` verdicts recorded once
per proposal and shown on the proposal detail page), its own IRSA role reaching
only the proposals table and the graph, and no mutation code, member IAM, or
alerting. 6b-2c remains the slice that adds live freshness, the mutation,
caps, SNS alerting, and the member-role template — behind the same worker's
`execute` mode.

Implementation note (2026-11-30, 6b-2c): the execution half shipped — atomic
single-use claims, AssumeRole + identity check, live freshness, the mutation,
post-verification, caps (≤5/account/24 h, ≤20 global), SNS alerts on every
terminal outcome, the member template, the dedicated
`<name_prefix>-khalifa/response-executor` ExternalId secret, and the
`verify` → `execute` kill switch. Verify mode now uses **live** checks when the
member role is configured. Enabling execute remains an operator sequence: deploy
the member role per account (explicit IAM confirmation at apply), add
`EXECUTOR_EXTERNAL_ID` to the mounted secret, run the verify review window,
then flip the mode. Defaults: off.

Implementation note (2026-12-04, enablement helpers): the member-role
deploy/verify script (`scripts/deploy-response-executor-role.sh`) shipped and
`OPERATIONAL.md`'s runbook points at it; the safety review's dry-run requirement
is now pinned by an explicit assertion that verify mode never calls
`UpdateAccessKey` against the recording IAM fake. Defaults remain `off`;
enabling execute still requires the operator sequence above — member role per
account, `EXECUTOR_EXTERNAL_ID` mounted, verify review window, then the mode
flip.

## 5. Caps and blast radius

- **≤5 executions per account per trailing 24 h** and **≤20 globally per
  trailing 24 h**, counted from `executedAt` on `succeeded` proposals
  (Scan with a projection; bounded). When a cap blocks, the proposal **stays
  `approved`** — it is retried once capacity frees (or expires); it is not
  failed for capacity.
- **Concurrency 1** (`replicas: 1` + serialized processing); the atomic claim
  remains the guarantee even if replicas change later.
- Bounded work per poll (≤10 claims) and per proposal (one key, one call).

## 6. The last-active-key guard (fail closed)

If the key is the user's **only `Active` key**, the executor refuses
(`failed`, `result: last active key`) unless the proposal explicitly carries
`params.allowLastActiveKey: 'true'` — deactivating a principal's last key can
lock out automation or a human, and that must be a deliberate, reviewed choice
visible in the proposal itself, not a default. This guard is part of the
design, not a cap.

## 7. IAM (all grants are explicit operator confirmations at apply, per AGENTS.md §1.1)

**Hub side** — new IRSA role `response-executor` (own ServiceAccount; never
shared with any other workload):

- `sts:AssumeRole` on `arn:aws:iam::*:role/<executor_role_name>` (the fixed
  member-role name is the scope; see the confused-deputy note below).
- `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:Scan` on the
  `response-proposals` table only.
- `neptune-db:ReadDataViaQuery`, `neptune-db:GetEngineStatus` (verify mode).
- `sns:Publish` on the issues topic only.
- Reads `EXECUTOR_EXTERNAL_ID` from a dedicated Secrets Manager entry
  (`<name_prefix>-khalifa/response-executor`) via External Secrets — never
  logged, never in values.

**Member side** — new CloudFormation template
`templates/SecurityGraphResponseExecutorRole.yaml`, deployed like the collector
role (directly or as a StackSet), parameters `TrustedPrincipalArn` (the hub
role), `ExternalId`, `RoleName`:

```json
{
  "Effect": "Allow",
  "Action": ["iam:GetAccessKeyLastUsed"],
  "Resource": "*"
},
{
  "Effect": "Allow",
  "Action": ["iam:ListAccessKeys", "iam:UpdateAccessKey"],
  "Resource": "arn:aws:iam::<account>:user/*"
}
```

`GetAccessKeyLastUsed` supports no resource-level restriction (AWS documents
`Resource: "*"`); it is read-only. No managed policies.

**Confused deputy**: `AssumeRole` uses the dedicated ExternalId and an
exact-role-name resource; step 3's `GetCallerIdentity` check makes any wrong
target account fail closed before a read, let alone a write. Deactivating a
key in the wrong account is therefore impossible even if the ExternalId leaked.

## 8. Rollback

Re-activation is `iam:UpdateAccessKey(..., Status: 'Active')` — one console or
CLI call by the operator using their own credentials; the executor's `result`
records the pre-change status, the key's last-used snapshot, and
`rollbackNote: "Re-activate with iam:UpdateAccessKey Status=Active; previous
status was Active as verified at <ts>."` Automatic rollback is deliberately
not built (it is itself a mutating path and would need its own review).

## 9. Alerting

Every terminal outcome publishes to the existing issues SNS topic
(`ISSUES_TOPIC_ARN`):

```json
{
  "source": "khalifa-response-executor",
  "action": "deactivate-iam-access-key",
  "proposalId": "<ulid>",
  "accountId": "<12 digits>",
  "resourceArn": "<key arn>",
  "outcome": "succeeded" | "failed" | "executed-unverified",
  "reason": "<short text>",
  "at": "<iso>"
}
```

Subject: `Khalifa response executed: deactivate-iam-access-key (<outcome>)`.
There is no notification-less execution: outcomes that skip the alert do not
count as done. The operator is the page.

## 10. Required tests before 6b-2c ships (from the safety review §5)

- Conditional transitions: two concurrent workers, exactly one claim; a
  decided/expired proposal is never claimed.
- Freshness failures fail closed: key missing, key already `Inactive`, user
  mismatch, wrong assumed account, `GetCallerIdentity` mismatch.
- Caps: per-account and global windows enforced; blocked proposals stay
  `approved`.
- Last-active-key guard: refused without the explicit param, allowed with it.
- Dry-run and verify modes mutate nothing — asserted against a fake AWS client
  that records every call (`UpdateAccessKey` must never appear).
- Post-verify matrix: Inactive→succeeded, still-Active→failed, unreadable→
  succeeded+unverified with its distinct alert.
- Rollback note recorded on every success.
- End-to-end against a dev account, followed by manual re-activation, before
  `execute` mode is ever enabled anywhere.

## 11. What this closes in the parent design

- §4.3 first executor defined to the primitive; the catalogue remains the
  ceiling.
- §5 items 1–4 and 6 have concrete mitigations here (single-use claims, live
  freshness, caps, confused-deputy guard, notification on every outcome).
- §7: sources (Security Hub only — already shipped), approval model (Admin-only,
  single-use), appetite (this action first), caps (above), alerting (SNS)
  are decided; snippet-PR egress (draft-remediation-pr) remains open until that
  action's own note.
