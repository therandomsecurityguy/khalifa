# Security Graph - Operational Checklist

## A. EKS Architecture Summary

### Components

1. **api-service** - REST API deployment (2 replicas by default, optional HPA)
2. **ui** - Next.js UI deployment
3. **rule-runner** - Risk CronJob (every 6 hours)
4. **org-collector** - Organization collection CronJob
5. **incremental** - SQS incremental collector Deployment
6. **graph-writer** - ClusterIP-only graph persistence Deployment
7. **compliance** - Compliance CronJob
8. **cloudtrail-analyzer** - CloudTrail usage CronJob (Athena → AccessAnalyzerCache; optional anomaly nodes via graph-writer)
9. **flow-log-analyzer** - VPC flow-log CronJob (Athena → TrafficObservations; **suspended by default**, reuses the cloudtrail-analyzer IRSA role)
10. **threat-intel-import** - CronJob: imports customer threat-intel lists from S3 into ThreatIndicators (**suspended by default**, runs as the rule-runner service account)
11. **recompute-worker** - Deployment (rendered only when the recompute queue is wired): drains IAM-change signals and re-runs the policy evaluator, at most once per `RECOMPUTE_MIN_INTERVAL_SECONDS`; uses the policy-evaluator IRSA role
12. **dspm-scanner** - CronJob: secret scanning of S3 objects and Lambda environment variables (Macie primary, regex fallback; findings written via graph-writer)
13. **policy-evaluator / least-privilege-sweep** - Lambdas: effective permissions, escalation paths, rightsizing
14. **IRSA roles** - IAM roles for pod authentication to Neptune/DynamoDB/SQS

### Network Flow

```
User → ALB (443) → api-service (ClusterIP) → Neptune (8182)
                                                    ↓
                                            DynamoDB (Issues table)
```

## B. IRSA Configuration (Critical for Security)

### API Service Role Permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:REGION:ACCOUNT:table/SecurityIssues",
        "arn:aws:dynamodb:REGION:ACCOUNT:table/SecurityIssues/index/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["neptune-db:Connect"],
      "Resource": "arn:aws:neptune-db:REGION:ACCOUNT:*"
    }
  ]
}
```

### Rule Runner Role Permissions

Same as API Service + `dynamodb:UpdateItem` for status updates.

## C. Network Policies

### Pod Egress Restrictions

- **api-service**: Only to Neptune (8182), AWS API (443)
- **rule-runner / compliance / graph-writer**: Neptune (8182), AWS API (443)
- **org-collector / incremental / cloudtrail-analyzer**: graph-writer Service port and targetPort, AWS API (443), Neptune as needed
- **graph-writer ingress**: collectors and the CloudTrail analyzer, on the container/target port; Service is ClusterIP and is not on the Ingress
- **graph-writer auth**: `/mutations` requires `GRAPH_WRITER_TOKEN` and accepts the collector's per-run reconcile; `/livez` and `/readyz` stay unauthenticated for probes
- **collection secrets**: `COLLECTOR_EXTERNAL_ID` and `GRAPH_WRITER_TOKEN` are never ConfigMap data. Leave `collection.externalId` and `graphWriter.token` empty and set `externalSecrets.targetName` (for example `khalifa-runtime`) so workloads mount an existing Secret. Helm-owned Secrets are only rendered when those two values are set. Graph-writer mounts the token key; collectors mount ExternalId plus token.

Render and review with:

```bash
helm template khalifa deploy/helm/khalifa --values <environment-values.yaml>
```

## D. Logging & Observability

### CloudWatch Setup

```bash
# Log group retention
aws logs put-retention-policy \
  --log-group-name /aws/eks/security-graph-cluster/workload \
  --retention-in-days 90
```

### Dashboards and alerts

- [`deploy/observability/grafana-dashboard.json`](deploy/observability/grafana-dashboard.json)
  ships the API dashboard (request rate by status, 5xx ratio, average latency,
  top routes); import it and select the Prometheus data source.
- `prometheusRule.enabled: true` in the chart renders alerts for API metrics
  absence (15m), 5xx ratio above 5% (10m), and average latency above 1s (10m)
  — the thresholds in section E. Extra groups append through
  `prometheusRule.rules`.
- Domain alerts ride cached gauges refreshed every five minutes
  (`khalifa_open_issues{severity}`, `khalifa_reconciliation_ok` /
  `_status` / `_age_seconds`, `khalifa_domain_metrics_ok`): reconciliation
  not OK (15m, critical), older than 36h (1h), and a failing refresh (30m).
- AWS-side failures publish to the CDK stack's `security-graph-alarms` SNS
  topic: DLQ not empty, incremental queue stalled (>15m), queue-processor
  Lambda errors. Subscribe an address with the stack's `alarmEmail` property.

### Monitoring URLs

- CloudWatch Log Insights: `/aws/eks/security-graph-cluster/workload`
- X-Ray: Service map for api-service
- Prometheus metrics: `http://<pod>:8080/metrics`

## E. SLOs

| Service     | SLO                   | Alert Threshold   |
| ----------- | --------------------- | ----------------- |
| API         | 99.9% availability    | < 99.5% for 5 min |
| API         | p99 latency < 500ms   | > 1s for 5 min    |
| Rule Runner | 99% execution success | > 2 failures/day  |
| Rule Runner | Execution < 30 min    | > 45 min          |

## F. Runbooks

### Runbook: API Pod High CPU

1. Check HPA: `kubectl get hpa -n security-graph`
2. Describe pod: `kubectl describe pod -l app.kubernetes.io/component=api -n security-graph`
3. Check logs: `kubectl logs -l app.kubernetes.io/component=api -n security-graph --tail=100`
4. Scale manually if needed: `kubectl scale deployment khalifa-api --replicas=5 -n security-graph`

### Runbook: Rule Runner Job Failed

1. Check job status: `kubectl get job -n security-graph`
2. View logs: `kubectl logs job/<job-name> -n security-graph`
3. Check Neptune connectivity from pod
4. Retry manually: `kubectl create job --from=cronjob/khalifa-rule-runner rule-runner-manual -n security-graph`

### Runbook: Neptune Query Timeout

1. Check Neptune cluster status in Console
2. Increase query timeout in configmap
3. Check for long-running queries in Neptune Insights
4. Consider scaling Neptune instance

### Runbook: Enabling the CloudTrail analyzer

The `cloudtrail-analyzer` CronJob ships suspended. It queries the organization trail through Athena, and everything on the Khalifa side is created by `khalifa-data` once `cloudtrail_logs_bucket` (plus `cloudtrail_organization_id` and `cloudtrail_logs_kms_key_arn`) is set: the Glue database and `cloudtrail_logs` table with partition projection, the Athena workgroup, the encrypted results bucket, and the analyzer role's Athena / Glue / S3 / KMS statements. `helm_values.config` then carries `athenaDatabase`, `athenaWorkgroup`, and `athenaResultsLocation`.

The trail bucket and its KMS key are owned by the audit account, so two grants must be made there for `arn:aws:iam::<home account>:role/<name_prefix>-khalifa-cloudtrail-analyzer` before the CronJob is unsuspended:

1. Bucket policy on the trail bucket: `s3:GetBucketLocation` and `s3:ListBucket` on the bucket; `s3:GetObject` on `<bucket>/AWSLogs/<organization id>/*`.
2. Key policy on the trail's KMS key: `kms:Decrypt`.

Then set `cloudtrailAnalyzer.suspend = false` in the environment's Helm values. The first run scans `ANALYSIS_DAYS` (default 90) days of the collected accounts; every query bounds the `log_date` partition, so Athena reads only that window. A `Query cannot be completed` or `AccessDenied` from Athena on the first run means one of the two grants above is missing.

### Runbook: Enabling Bedrock and SageMaker data events (shadow-AI depth)

Shadow-AI detection (`SHADOW_AI_USAGE` → RULE-043 → KH-AI-4) reads the management plane by default: Bedrock and SageMaker control-plane calls are in every organization trail. Model-invocation calls — `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`, `ConverseStream`, `InvokeAgent`, `InvokeEndpoint` — are data-plane events: CloudTrail records them only when the trail has data-event selectors for those services. The behavior mirrors observed reachability without flow logs: the surfaces state the gap rather than implying completeness.

The trail belongs to the audit account; `khalifa-data` cannot change it. To add data-plane depth:

1. In the audit account, add data-event selectors to the organization trail for the Bedrock and SageMaker resource types the account actually uses (narrowest possible ARNs) — console or `aws cloudtrail put-event-selectors` with advanced selectors. Data events are billed per event in CloudTrail and scanned by Athena like management events, so scope them deliberately.
2. Confirm delivery: org trails normally write data events to the same S3 path (`AWSLogs/<org id>/...`), which the analyzer's existing bucket and KMS grants already cover. If the trail delivers them elsewhere, extend the analyzer role's grants (bucket policy and key policy, as in the analyzer runbook above).
3. Nothing to change in Khalifa: the shadow-AI query already includes the data-plane event sources, so invocation calls appear in `SHADOW_AI_USAGE` anomalies (subject to `AI_PRINCIPAL_ALLOWLIST`) with the event names in the anomaly detail, and on `/ai/shadow`.
4. Verify: after the next analyzer run, an anomalous principal's detail on `/ai/shadow` names an invocation call, and the audit account's CloudTrail event history shows the same `InvokeModel`-class events for the window.
5. Coverage honesty: the API's coverage statement never claims data-plane completeness, because Khalifa cannot read the trail's data-event configuration. Treat "no invocation calls" as "none recorded in the trail", not as "none happened".
6. Rollback: remove the data-event selectors. Anomalies expire with the 7-day evaluation window (the analyzer's reconcile removes them); no Khalifa configuration needs reverting.

### Runbook: Enabling Bedrock model invocation logging (invocation baselines)

The optional model-invocation input baselines actual `bedrock-runtime` calls per principal — independent of CloudTrail data events, because Bedrock writes its own invocation logs. The input is off by default; the analyzer skips it unless `model_invocation_logs_s3_uri` is set.

1. In each Region whose Bedrock usage should be baselined, enable **Model invocation logging** in the Bedrock console (Settings → Model invocation logging) and deliver to an S3 bucket in the same account and Region. Leave the data-type selections (prompts/responses) off: Khalifa's catalogue declares metadata columns only, so the analyzer never reads prompt or response bodies either way.
2. Set `model_invocation_logs_s3_uri` on `khalifa-data` to the folder Bedrock writes into — for example `s3://my-bedrock-logs/AWSLogs/111122223333/BedrockModelInvocationLogs/us-east-1/` — and apply. The module creates a Glue table with date-hour partition projection and grants the analyzer role its read permissions.
3. Re-deploy the chart so `MODEL_INVOCATION_LOGS_TABLE` reaches the analyzer ConfigMap, and confirm `cloudtrailAnalyzer.suspend = false`.
4. Verify: after the next analyzer run, `/ai/shadow` shows the **Model-invocation baselines** card and `GET /ai/invocation-anomalies` serves the same rows. A first run can legitimately produce nothing until enough baseline days exist — the cold-start floor is a flat 100 calls/day.
5. Coverage honesty: the input is per-bucket and per-Region — Bedrock destinations must be in the same account and Region, so aggregated multi-account logging needs its own pipeline first. The card states its source; an empty list means "not recorded", never "none happened".
6. Rollback: unset `model_invocation_logs_s3_uri` (Terraform removes the table and grants) and re-deploy. Existing anomalies expire with the next analyzer reconcile.

## G. Security Hardening

### Must Do Before Production

1. [ ] Enable VPC Flow Logs
2. [ ] Configure GuardDuty on all accounts
3. [ ] Enable the CloudTrail analyzer (see the runbook above)
4. [ ] Restrict IAM roles to minimum required permissions
5. [x] Enable encryption at rest for DynamoDB (khalifa-data CMK)
6. [ ] Enable encryption in transit for Neptune
7. [ ] Configure WAF on ALB
8. [ ] Review and restrict NetworkPolicies
9. [ ] Enable Pod Security Standards (restricted)
10. [ ] Configure RBAC for namespace access
11. [ ] Verify release image signatures (`cosign verify`, below)

### Verifying release images

Every release signs each published digest keyless with cosign (Sigstore); the
build's provenance and SBOM attestations ride along with it. For private ECR,
log in first (`aws ecr get-login-password` | `docker login`) so cosign can
reach the registry, then pin the deploy digest:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/therandomsecurityguy/khalifa/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/example-khalifa-api@sha256:<digest>"
```

The identity regexp pins the repository the signature must come from; the
digest is the one already pinned in `terraform.tfvars`.

## H. Deployment Commands

> Automated and agent-driven installs must follow [`AGENTS.md`](AGENTS.md);
> the end-to-end secure workflow also lives in
> [`deploy/terraform/examples/complete/README.md`](deploy/terraform/examples/complete/README.md).

```bash
# Deploy through the environment repository's Terraform root
terraform apply

# Check deployment status
kubectl rollout status deployment/khalifa-api -n security-graph

# View API logs
kubectl logs -l app.kubernetes.io/component=api -n security-graph -f

# Scale API service
kubectl scale deployment khalifa-api --replicas=5 -n security-graph

# Manual rule runner execution
kubectl create job --from=cronjob/khalifa-rule-runner rule-runner-manual -n security-graph
```

### Runbook: Enabling observed reachability (VPC flow logs)

1. Confirm VPC flow logs are delivered to an S3 bucket for the collected
   accounts (org delivery under `AWSLogs/<org-id>/<account>/vpcflowlogs/...`,
   or the single-account path without the org id).
2. In `khalifa-data`: set `flow_logs_bucket` (plus `flow_logs_prefix`,
   `flow_logs_organization_id`, `flow_logs_kms_key_arn` as applicable).
   `cloudtrail_logs_bucket` must also be set: the analyzer reuses that
   database, workgroup, and results bucket. Apply; neither the bucket policy
   nor a KMS key is changed here — the owning account must allow the
   `cloudtrail-analyzer` IRSA role (see above).
3. Set the flow-log image in the environment values and unsuspend:
   `flowLogAnalyzer.image` (the rule-runner digest) and
   `flowLogAnalyzer.suspend=false`. The window is `flowLogAnalyzer.days`
   (default 7, max 31). Cost note: each run scans the window with Athena and
   writes up to 5000 observations; `flowLogAnalyzer.schedule` defaults to
   daily 04:00 UTC.
4. Verify: run the job once (`kubectl create job --from=cronjob/khalifa-flow-log-analyzer flow-log-manual -n security-graph`),
   check `TrafficObservations` has rows, then the next collector run marks
   instances `traffic_observed` (visible as the Observed traffic fact on
   issue pages, and in path likelihood as observed reachability).
5. Rollback: re-suspend the CronJob; observations expire by TTL (30 days) and
   the collector stops seeing fresh rows (a stale row still marks an instance
   until it expires — acceptable, traffic was real).

### Runbook: Importing customer threat-intel lists

1. Put plain lists in an account-owned S3 bucket: one indicator per line,
   `#` comments and blanks ignored. IPs (v4/v6) in one object, 12-digit
   account ids in another, CVE ids in a third, and EPSS scores in a fourth as
   `CVE-YYYY-NNNN,score` (the first two columns of the FIRST EPSS CSV work
   as-is; an export of the CISA KEV catalogue's CVE ids works for the CVE
   list).
2. In `khalifa-data`: set `threat_intel_list_bucket` (grants the rule-runner
   role `s3:GetObject` on it) and any of `threat_intel_ip_list_s3_uri`,
   `threat_intel_account_list_s3_uri`, `threat_intel_cve_list_s3_uri`,
   `threat_intel_epss_list_s3_uri` (flow into the chart's config), plus
   `threat_intel_ttl_days` (default 90). Apply.
3. Set `threatIntelImport.image` (the rule-runner digest) and unsuspend or
   run it once:
   `kubectl create job --from=cronjob/khalifa-threat-intel-import threat-intel-manual -n security-graph`.
   An unreadable list fails the job (exit non-zero) so the failure is visible;
   invalid lines are skipped and counted in the log.
4. Verify: `ThreatIndicators` gains rows with a TTL; the next rule run scores
   matching anomaly IPs / trusted external accounts with the +10
   threat-intelligence factor, marks a path exploit-available when one of its
   CVEs is on the known-exploited list, takes the higher of CVSS/EPSS for
   exploitability, and records matches on the issue.
5. Freshness is the TTL: an indicator dropped from the list expires by itself
   up to `threat_intel_ttl_days` after it was last imported. AWS's own managed
   reputation lists need no import (GuardDuty applies them; RULE-018/RULE-029
   already consume the findings). Auto-ticketing stays off for matched issues
   until `/rules/quality` shows measured precision.

### Runbook: Event-triggered recompute

The recompute worker is rendered only when `collection.recomputeQueueUrl` is set
(the complete example/Terraform wires it). It is always-on by design:

- Producer: the incremental collector sends one message per five-minute window
  when a batch touched IAM. Watch `Queued an event-triggered recompute` in the
  incremental collector logs.
- Worker: watch `Event-triggered policy evaluation complete` and
  `Recompute skipped inside the minimum interval` in the recompute-worker pod.
  Tune `recomputeWorker.minIntervalSeconds` (default 900) if the evaluator runs
  too often for the graph's size.
- Failures: an evaluation error leaves messages for SQS redelivery; three
  receives land them in the recompute DLQ. The scheduled evaluator CronJob
  remains the backstop if the worker is down.

### Runbook: Detection ingress and targeted re-runs

Phase 6's ingress slices (`docs/phase6-defend-loop.md` §3.5): a FIFO queue plus
a worker that validates Security Hub finding envelopes, counts what arrives,
and maps each finding's resources against the graph **read-only**. When a
finding that would match RULE-018 is already in the graph, the worker also
enqueues a **targeted re-run**, and its consumer runs exactly that rule —
bounded — so the evaluation happens minutes after the event instead of at the
next scheduled rule run. Nothing else acts: no graph writes, no other rule is
run, and the scheduled rule run remains the floor. Both workers render from
`collection.detectionIngressQueueUrl` / `collection.targetedRerunQueueUrl`
(Terraform wires both).

- Wiring (operator, explicit): in the Security Hub admin (audit) account,
  create an EventBridge rule matching `source: aws.securityhub` and
  `detail-type: Security Hub Findings - Imported`, targeting the
  `<name_prefix>-khalifa-detection-ingress.fifo` queue. Then set
  `detection_ingress_event_rule_arns` to the created rule ARNs and apply.
  The queue policy is fail-closed: until the exact rule ARNs are listed, no
  source can send (only services may send at all).
- Ingress worker: watch `Detection ingress shadow batch` and
  `Detection ingress shadow totals` in the detection-ingress pod. They carry
  the classification counters (accepted/rejected envelopes, findings,
  unmapped findings, parent-scope unverified findings, rejection reasons), the
  mapping counters (`findingsMapped`, `findingsInGraph` — the collection lag,
  `mappedResources`/`unmappedResources`, `exposedMappedResources`,
  `rule018Hints`, `skippedFindings`, `failures`), and the targeted counters
  (`runnableFindings` — hints already collected; `enqueued`; `withheld` when
  the targeted queue is unset; `sendFailures`).
- Targeted re-runs: the `<name_prefix>-khalifa-targeted-rerun.fifo` queue is
  drained by the targeted-rerun Deployment, which runs as the rule-runner role
  and runs the named rules with the same run context the scheduled run uses
  (idempotent issue upserts). Watch `Targeted rule re-run complete` and
  `Targeted re-run batch`. `targetedRerun.minIntervalSeconds` (default 300)
  bounds how often a run may happen; messages arriving inside the interval are
  **left for redelivery** (not dropped), as are messages whose run failed or
  errored. After three receives they land in the
  `<name_prefix>-khalifa-targeted-rerun-dlq.fifo` DLQ. Malformed messages and
  messages naming only unknown or disabled rules are counted and deleted.
- Coverage statements: every surface that consumes ingress says whether it is
  on. The worker rewrites a `DetectionIngressHeartbeat` vertex
  (`arn:aws:khalifa:<region>:<home account>:detection-ingress/heartbeat`) on
  startup, immediately for its first recorded event, and at most once per 10 s
  after that; `GET /issues`, `GET /attack-paths/search`, the attack-path
  simulation, and `GET /ai/shadow` read it into an `ingress` block
  (`{ enabled, sources, lastEventAt, lagSeconds, note }`) and the UI renders
  the note on those pages. No heartbeat means ingress is not configured (or
  never connected) — the note states the scheduled-cadence fallback; a
  connected ingress without events says exactly that, and an unreadable graph
  is a stated read failure. Heartbeat writes are best-effort: watch
  `heartbeat.writes`/`heartbeat.failures` in the totals log; a failure never
  affects event processing.
- Bounds and failure behavior (ingress): at most 100 findings per message and
  200 resources per finding; malformed envelopes and findings are counted,
  logged, and deleted (redelivery cannot improve them). Mapping is capped per
  batch at 200 findings and 500 distinct resource ids, queried as id lookups in
  chunks of 50; findings beyond a cap (or with unescapable ids) are counted as
  skipped. A failed mapping read or enqueue is counted and never holds ingress
  messages for redelivery — deletion precedes mapping.
- Reading the counters: `findingsInGraph` near zero means events arrive ahead
  of the collector, so nothing is runnable and a targeted re-run would find
  nothing new — a targeted collection trigger is deliberately **not** built
  yet; these counters are the evidence for whether one is needed.
  `rule018Hints` vs `runnableFindings` shows that split directly.
- Honesty: the graph itself still updates only on the collector's schedule;
  targeted runs only bring RULE-018's next evaluation forward for findings
  already collected, and the scheduled rule run remains the floor. Coverage
  statements arrive with the coverage slice; until then no surface claims
  near-real-time coverage. Findings for accounts reachable only through
  `collection_parent_ids` are counted with unverified scope (shadow mode does
  not call Organizations).

### Runbook: Response executor

The response executor is Phase 6's only mutating worker
(`docs/phase6-action-deactivate-iam-access-key.md`) and it exists for exactly
one call: `iam:UpdateAccessKey(Status=Inactive)` on the single key an approved,
unexpired proposal names. `responseExecutor.mode` selects its behavior —
`off` (default; no worker rendered), `verify`, or `execute` — and reverting the
mode (values + rollout restart) is the kill switch.

**Before execute can run (operator steps, each explicit):**

1. Apply `templates/SecurityGraphResponseExecutorRole.yaml` in every collected
   account (directly or via StackSet) with `TrustedPrincipalArn` = the hub
   `response-executor` IRSA role, the `EXECUTOR_EXTERNAL_ID` from Secrets
   Manager (`<name_prefix>-khalifa/response-executor`; never print it), and the
   role name matching `responseExecutor.roleName`.
   `scripts/deploy-response-executor-role.sh` automates this per profile
   (`--trusted-role-arn` + `--hub-profile` + `--external-id-secret` for a first
   deploy; `--verify-only` diffs the attached policy against the template) and
   never prints the ExternalId.
2. Add `EXECUTOR_EXTERNAL_ID` to the External Secrets sync (a `data` entry
   whose `remoteRef.key` is that secret) or to the mounted Kubernetes secret;
   the executor fails closed without it.
3. Run `verify` for a review window; then flip to `execute`.

**Verify mode** records a pre-check once per proposal (`verifiedAt` +
`verification { outcome: ready|blocked, reasons, source, checkedAt }`):
graph-based when no member role is configured, **live** (AssumeRole + the same
checks execution would run) when `responseExecutor.roleName` and the ExternalId
are present. A blocked verdict is advisory (graph or live) and never authorizes
anything; verdicts never gate execution.

**Execute mode**, per approved+unexpired proposal, in order: atomic claim
(`approved + unexpired → executing`; a lost race skips), AssumeRole + identity
check (the assumed account must equal the target), live freshness (key exists
and Active on the named user, key tied to the same user, last-active-key guard
unless the proposal carries `allowLastActiveKey: 'true'`), the single mutation,
then post-verification. Outcomes: `succeeded` (post-verified `Inactive`),
`failed` (any check/mutation failure, with the reason in `result` — the
approval is consumed; re-propose if still warranted), and the distinct
`succeeded` + `verified: 'unavailable'` case (mutation acknowledged, verify
read failed) which is alerted as `executed-unverified`, never rounded to a
clean success.

**Caps** (per trailing 24 h): ≤5 executions per account, ≤20 globally;
blocked proposals stay `approved` for later rather than failing. **Alerts**:
every terminal outcome publishes to the issues SNS topic
(`outcome: succeeded|failed|executed-unverified`); alert failures are counted
(`alertFailures`) and logged as errors but never undo an execution. **Rollback**
is manual: `iam:UpdateAccessKey(..., Status: 'Active')` from the operator's own
credentials — the proposal's `result` and `rollbackNote` record exactly what to
re-activate. Watch `Proposal verified` / `Proposal executed` /
`Response executor poll` in its logs.

## I. Graph Query Profiling

Neptune serves id lookups from the index; a property filter on a whole label
(for example `g.V().hasLabel('EffectivePermission').has('principal_arn', x)`)
scans the label instead. Khalifa keys derived vertices by deterministic ids
(resource ARNs, `eff-perm:<principal ARN>`, `edge-<sha256>`) so hot lookups are
id steps, and CIEM/label-wide traversals are paged with `range(low, high)`.

Before adding a new query, profile it from a workload pod that already has
Neptune access (the rule-runner or graph-writer ServiceAccount has IRSA):

```bash
POD=$(kubectl -n khalifa get pod -l app.kubernetes.io/component=rule-runner -o name | head -1)
kubectl -n khalifa exec "$POD" -- node -e '
  const Gremlin = require("gremlin");
  const c = new Gremlin.driver.Client(process.env.NEPTUNE_URL, { traversalSource: "g" });
  c.submit(process.argv[1]).then((r) => console.log(JSON.stringify(r.toArray(), null, 2)));
' "g.V().hasLabel(''EffectivePermission'').limit(1).profile()"
```

Queries worth profiling after a schema or traversal change:

- `g.V().hasLabel('EffectivePermission').has('principal_arn', <arn>).profile()` vs `g.V('eff-perm:<arn>').limit(1).profile()` (expect an id/index hit and no full-label scan)
- `g.V().hasLabel(within('IamUser', 'IamRole')).values('arn').range(0, 1000).profile()`
- `g.E().hasLabel('TRUSTS').range(0, 1000).profile()`
- `g.V().has('is_internet_exposed', true).repeat(out().simplePath()).times(4).profile()` (attack-path cost)
- The rule templates in `packages/risk-engine/src/rules.ts` and the compliance evaluators, which run on a schedule

Read the profile output for: a `NeptuneGraphStep` with an id or index hit, no
`HasStep` over a whole label at the start of the traversal, and the traverser
count at each step. The evaluator lambdas log a warning when a bounded
enumeration hits its item cap (`maxItems`, default 50000), which is the signal
that a label-wide traversal needs paging or reshaping.

## J. Trust-center sync

The nightly `Trust center sync` workflow renders Khalifa's publishable CIS
posture into a static in-repo trust-center site (`trust-center/`) and deploys
it to Cloudflare Pages. It stays disabled until `TRUST_CENTER_PROJECT` is
configured; variables and secrets are listed in
[`scripts/trust-center-sync/README.md`](scripts/trust-center-sync/README.md).

What it sends: only the requirements whose Security Hub status (FAILED when any
account/Region fails, otherwise PASSED) has held for
`reconciliation.minAgreementDays` with no missing data and that appear in
`reconciliation.publishAllowlist`, as `{requirement, title, section, status}`.
No accounts, Regions, counts, evidence, or disagreements.

An accepted exception changes only what is published: when every failing
finding of a requirement is covered by a configured `reconciliation.exceptions`
entry, the requirement publishes as `EXCEPTION` (the page shows it as partial,
with a "documented and time-limited exception" note) instead of failing; any
failure the exceptions do not cover still publishes FAIL. Each exception names
a Security Hub control id, the finding's resource id exactly, a reason, an
owner, an approver, and dates (`approvedOn` / `expiresOn`, at most 365 days
apart). An invalid entry stops reconciliation entirely, so nothing is published
from a bad list. Khalifa compared the finding with Security Hub before the
exception and still records it as a disagreement-free failure.

Every run also detects regressions — failing findings that were not failing in
the previous record (a newly onboarded account is never flooded with them) —
and requirements that went from PASS/EXCEPTION to FAIL, in which case an
expired exception is the stated reason. When `ISSUES_TOPIC_ARN` is configured,
the compliance job publishes one message per run with the regressions
(`kind=cis-regression`) to that topic; a `STALE` record carries the previous
failing set forward so an outage never forgets what was failing. The internal
status view is `GET /compliance/reconciliation/status` (staff only, Viewer+):
it lists every requirement's published state and blockers, every exception's
state (`ACTIVE` / `EXPIRING_SOON` / `EXPIRED` / `UNUSED`), and the run's
regressions.

Mapped frameworks (SOC 2, ISO 27001, PCI DSS, NIST SP 800-53, NIST CSF 2.0,
ISO 27017, ISO 27018, ISO 42001, NIST AI RMF) publish through the same
endpoint: a
requirement appears only while every mapped control is reconciliation-
publishable (CIS) or assessed PASS/FAIL in the latest Khalifa baseline report
(`REPORTS_TABLE`). If that report is unreadable, the endpoint serves CIS only —
mapped frameworks stay unpublished rather than failing the response.

The page states how it is monitored (the "Continuous monitoring" section):
assessment and publication cadence come from `trust-center/site.config.json`
(`monitoring.assessmentCadence` / `monitoring.publishCadence`), and the
staleness window is the API's own published `maxAgeHours` (24h). That makes the
claim "when the last assessment is older than 24 hours, every framework
unpublishes automatically" data-derived rather than a promise. If
`monitoring.staleAfterHours` in the site config contradicts the API's value,
the site build fails instead of publishing a false claim.

Run it by hand after a compliance cycle:

```bash
gh workflow run "Trust center sync"
```

Or locally: `npm run trust-center:sync` (API envs) then
`npm run trust-center:build`; the site lands in `trust-center/dist/`.

Site customization lives in `trust-center/site.config.json` (company name,
security email, links, accent color, footer note). Framework and control
statuses are generated and never hand-edited. Subprocessors are generated too
once `VENDOR_REGISTER_TABLE` is wired to the vendor register: flag vendors in
`/vendors` (purpose and location required), and migrate any manual
`site.config.json` subprocessors into the register before the first sync after
upgrading — an empty feed renders an explicit "None".

It fails closed: a `STALE`/`MISSING` reconciliation record, an HTTP/auth error,
or a malformed payload leaves the previous configuration in place and fails the
job, so the previous Cloudflare Pages deployment stays live. A page that looks
unchanged usually means the workflow failed closed — check the job log.

Rotating the Access service token: create a new token for the Cloudflare Access
policy that fronts the API, update `CF_ACCESS_CLIENT_ID` /
`CF_ACCESS_CLIENT_SECRET` in the repository secrets, and set
`reconciliation.trustCenterSyncClientId` (Helm values) to the new client id.
Until both sides match, the endpoint accepts no one, by design.

Provenance for a deployed page: the page's publication details show the
generated-at time and the reconciliation record time; the same record is live
at `GET /compliance/reconciliation/publishable`.

### Making the trust center live, step by step

1. Deploy a release and keep the API's public hostname and the Cloudflare
   Access policy that fronts it (see [`AGENTS.md`](AGENTS.md) and the example
   README).
2. Configure the API side (Helm values): `reconciliation.securityHubRoleArn`,
   a non-empty `reconciliation.publishAllowlist`, and
   `reconciliation.trustCenterSyncClientId` set to the Access service token's
   client id. Reconciliation must record `OK` before anything publishes.
3. In Cloudflare Access, create a **service token** for the API hostname's
   policy; you need its client id and secret once.
4. In Cloudflare, create a Pages project and an API token that can edit Pages,
   plus the account id.
5. Configure this repository (the workflow stays skipped until
   `TRUST_CENTER_PROJECT` is set):

   ```bash
   gh variable set KHALIFA_API_URL            --body "https://api.example.com"
   gh variable set TRUST_CENTER_PROJECT       --body "khalifa-trust-center"
   gh variable set TRUST_CENTER_PUBLIC_URL    --body "https://trust.example.com"  # optional: enables the posture changelog
   gh secret set CF_ACCESS_CLIENT_ID
   gh secret set CF_ACCESS_CLIENT_SECRET
   gh secret set CLOUDFLARE_API_TOKEN
   gh secret set CLOUDFLARE_ACCOUNT_ID
   ```

6. Dry run locally (optional): `npm run trust-center:sync` then
   `npm run trust-center:build`, and open `trust-center/dist/index.html`.
7. First publish: `gh workflow run "Trust center sync"` (the nightly cron takes
   over afterwards).
8. Verify: the job's step summary, the Pages URL, each section rendering, and
   `/.well-known/security.txt`. Frameworks appear only when the record is `OK`
   and the requirement is allowlisted; a `STALE`/`MISSING` record publishes
   nothing (the previous deployment stays live).
9. Optional extras: a status-page link
   (`site.config.json` → `monitoring.statusPageUrl`), public documents,
   subprocessors (fed by the vendor register when `VENDOR_REGISTER_TABLE` is
   wired), FAQs, and the questionnaire answer sheet (published
   automatically as `/questionnaire.json`).

If the workflow was skipped, `TRUST_CENTER_PROJECT` is unset. If the page looks
empty, reconciliation is `STALE`/`MISSING` or nothing is allowlisted yet — the
fail-closed behavior, not a bug.

## K. Backup and restore

### What is covered

| Data                                                                                    | Mechanism                                                                                                               | Window                 |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| Neptune graph                                                                           | Automated cluster snapshots (`backup_retention_period = 7` in `khalifa-data`) plus a final snapshot on cluster deletion | 7 days                 |
| DynamoDB (all nine tables)                                                              | Point-in-time recovery enabled per table (`dynamodb.tf`)                                                                | 35 days                |
| Secrets Manager (`<name_prefix>-khalifa/runtime`, `<name_prefix>-khalifa/neptune-auth`) | Secret recovery window                                                                                                  | 30 days after deletion |
| Athena results / access logs (S3)                                                       | Lifecycle-expired (query results after 7 days) and regenerated on demand                                                | n/a                    |
| Trust center site                                                                       | Regenerated nightly from the publishable endpoint                                                                       | n/a — stateless        |
| Cognito users                                                                           | **Not backed up** — re-create or invite users (`admin-create-user`)                                                     | —                      |
| EKS cluster                                                                             | Operator-owned; recreated from Terraform                                                                                | —                      |

### Restoring DynamoDB

Point-in-time restores always create a **new table**; the protected original is
never overwritten. Restore, validate, then repoint the deployment:

```bash
aws dynamodb restore-table-to-point-in-time \
  --source-table-name SecurityIssues \
  --target-table-name SecurityIssues-restore \
  --restore-date-time 2026-11-15T00:00:00Z
# Validate counts and keys, then repoint the `*.Table` chart/terraform values
# (or adopt the restored name) and roll the API/rule-runner workloads.
```

Deletion protection stays on throughout — disabling it is not a restore step.

### Restoring Neptune

```bash
aws neptune describe-db-cluster-snapshots --db-cluster-identifier <name>
aws neptune restore-db-cluster-from-snapshot \
  --db-cluster-identifier <name>-restore --snapshot-identifier <snapshot-arn>
```

Update `neptune_endpoint` (module output → tfvars / chart values) and roll the
workloads. The graph is a projection of AWS truth: after a restore, re-run the
organization collector to reconcile anything newer than the snapshot instead of
trusting the restored copy blindly.

### Restoring secrets

- Inside the 30-day window: `aws secretsmanager restore-secret`. External
  Secrets re-pulls on its refresh interval; restart workloads that read the
  value at startup.
- Past the window: regenerate the collector ExternalId and graph-writer token,
  update the member-account trust policies (`scripts/deploy-collector-role.sh`),
  and redeploy. The values never go into files, tickets, or chat.

### Drill

Quarterly, on a scratch basis: restore one DynamoDB table to a `-restore` name
and compare row counts; restore a Neptune snapshot into a scratch cluster and
run a packet of rule queries against it; tear both down afterwards (the scratch
Neptune cluster is the cost item — keep it short-lived).
