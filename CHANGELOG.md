# Changelog

All notable changes to Khalifa.

## [Unreleased] - parse5 audit override

### Security

- **`parse5` forced to 8.1.1 for the UI test environment**: GHSA-wp8c-jm64-5g84 (high, denial of service through incorrect low-surrogate pairing) covers `parse5` 7.x, which `jest-environment-jsdom` pulls in through `jsdom` and `@types/jsdom`; there is no 7.x patch. The root `overrides` entry moves the tree to 8.1.1, clearing the advisory from `npm run ci:audit` (the remaining moderate/low advisories are unchanged).

## [Unreleased] - Request-body errors map to 4xx

### Fixed

- **Oversized or malformed request bodies now return 413/400 instead of 500**: `express.json`'s 32 KB limit rejection (and a JSON parse failure) fell through to the generic error handler, surfacing as `500 INTERNAL_ERROR` plus an "Unhandled error: PayloadTooLargeError" log line — found in the live security pass. The handler (now `middleware/error-handler.ts`, unit-tested directly) maps `entity.too.large` → `413 PAYLOAD_TOO_LARGE` and `entity.parse.failed` → `400 INVALID_JSON` without the unhandled-error log; everything else stays a logged 500. Verified live against the booted API with an automation token: a 40 KB POST returns 413, malformed JSON returns 400, and normal requests are unchanged.

## [Unreleased] - Service-token revocation

### Fixed

- **Automation-token revocation now takes effect, and last-use stamps record**: `createToken` wrote `revokedAt: null` / `lastUsedAt: null` placeholders, and DynamoDB's `attribute_not_exists` does not match an attribute that exists with NULL — so `revokeToken`'s condition never passed (it returned `false`, which `DELETE /service-tokens/:id` surfaced as a misleading 404 "not found" while the token stayed live) and `markUsed` never stamped a use. Creation now omits the placeholders, and both update conditions accept a legacy NULL via `attribute_type(..., 'NULL')`, so tokens minted before the fix are revocable too; `markUsed` additionally gains `attribute_exists(id)` so a raced-away row is never recreated. A new store-level suite evaluates the real condition expressions against item states (absent / NULL / set) — the prior tests mocked the store entirely, which is how the silent no-op slipped through — and the fix was verified against DynamoDB Local end-to-end: a fresh revoke flips verification to rejected, a legacy NULL row becomes revocable, and `lastUsedAt` records on use.

## [Unreleased] - DSPM scan failure reasons

### Added

- **Typed failure reasons on DSPM scan coverage**: bucket and Lambda-env failures now carry an `error_type` from a fixed set — `throttled`, `access-denied`, `not-found`, `invalid-request`, `other`, classified from the SDK status code and error name (never the raw message) — and bucket failures also record the engine that was checking when they failed (`failed_engine`: `macie` or `regex`), so the data-security coverage view says what failed and where instead of folding every failure into `other`. A Lambda whose environment cannot be decrypted (customer-KMS error) is now recorded as an `access-denied` failure rather than silently counting as clean.

### Fixed

- **Reconciliation holds only for runs actually cut short by the budget**: the classification budget now carries an `exhausted` flag set when the deadline actually stops sampling, instead of the handler re-checking the clock after the run — so a run that finished sampling but ran late still reconciles stale findings, while a genuinely truncated run keeps them.

## [Unreleased] - Macie finding detections

### Fixed

- **Macie findings are now counted where the data actually is**: the classifier reads `classificationDetails.result.sensitiveData[].detections[]` — Macie's managed data identifier IDs with per-detection counts — instead of mapping the finding's `type`. The old map used keys (`AWS_API_KEY`, `Email_Address`, …) that modern Macie findings do not carry, so a covered bucket could report no findings at all. The new map folds Macie's managed identifiers onto the existing 61-type catalogue (credentials, card data, dates of birth, names, addresses, GPS, cookies, vehicles, per-country national/tax identifiers by suffix, health identifiers); unknown identifiers are ignored. Each finding contributes its object key as a match `locations` entry (never values), and the ListFindings query now filters on `resourcesAffected.s3Bucket.name` plus `category: CLASSIFICATION`.

### Changed

- **Fail-closed Macie lookups**: a failed coverage or findings read now throws and fails the bucket — and therefore the run — instead of reading as "not covered"/"no findings", so a complete-run cleanup can never drop live findings because Macie briefly failed. Monitoring status comes from a single `DescribeBuckets` inventory per run (cached for per-bucket coverage checks), and the client retries adaptively (6 attempts). Routing guards are unchanged: a Macie-covered bucket is never downloaded, and a bucket both covered and tagged still fails the run.

## [Unreleased] - DSPM detector catalogue

### Added

- **The DSPM regex scanner now carries the full detector catalogue** ported from the production fork — 61 data types shared by the scanner, the API and the UI: cloud and developer credentials (GCP keys, Hugging Face, OpenAI/Anthropic and other AI services, Cloudflare, Vault, Terraform Cloud, 1Password, Datadog, Sentry, Grafana, Okta, Databricks, GitLab, package registries, database connection strings, kubeconfigs, Azure storage, Slack webhooks, HTTP Basic), card data (magnetic stripe, security code, expiry), bank details (IBAN with per-country checks, ABA routing numbers, labelled account/sort codes), national and tax identifiers for a dozen countries, passports, licences, dates of birth, names, addresses, GPS coordinates, cookies, health identifiers (NHS, Medicare, DEA, NPI, NDC, HCPCS, UDI), AI content (chat transcripts, embeddings) and model files recognised by name (`model_weights`, `pickled_model`, counted at any size without reads). Patterns stay linear on hostile object bytes; ambiguous types are keyword-gated (64-char window) and check-digit-validated by the new `validators.ts` (Luhn, IBAN mod-97, Verhoeff, CPF/CNPJ/RUT/CUIT/TFN/NHS/DEA/NPI/INSEE, SSN/ITIN), and a catalogue test fails CI when a data type is added without an emitter. `isSecretType`/`promoteClassification` now derive from the shared catalogue instead of hardcoded lists; the API and UI needed no changes — they were already built for the full catalogue.

## [Unreleased] - CIS 2.1.2: lifecycle-configuration scope

### Fixed

- **CIS 2.1.2 now matches Security Hub's S3.20 scope**: the collector reads `GetBucketLifecycleConfiguration` per bucket and records `has_lifecycle_configuration`, and the 2.1.2 evaluator skips buckets that have one — alongside the existing unversioned-bucket scoping — closing the documented discrepancy where such a bucket failed here and passed in Security Hub. A graph collected before the fact exists behaves as before. IAM: `s3:GetLifecycleConfiguration` joins the collector role's existing read-only S3 list (member template and home collection statements), pinned by the template test.

## [Unreleased] - Response-executor enablement helpers

### Added

- **`scripts/deploy-response-executor-role.sh`** (phase E): deploys or verifies the `SecurityGraphResponseExecutorRole` stack per member profile, mirroring the collector-role script — first deploys take `--trusted-role-arn` plus `--hub-profile`/`--external-id-secret` to read `EXECUTOR_EXTERNAL_ID` from Secrets Manager (never printed, length-checked), plain updates reuse the stack's parameters, `--verify-only` diffs the attached policy against the template's actions, and SSO profiles log in on demand. `OPERATIONAL.md`'s runbook points at it. Also pins the phase-6 safety review's dry-run requirement with an explicit assertion: verify mode never calls `UpdateAccessKey` against the recording IAM fake. The executor defaults stay `off`; enabling `execute` remains the operator sequence in the action's design note.

## [Unreleased] - Quality-gated auto-ticketing

### Changed

- **Auto-ticketing now holds for noisy rules** (phase D, calibration change): the risk run loads the latest persisted quality snapshot once per run, and a rule whose stored verdict is `noisy` — dismissal rate at or above `RULE_QUALITY_NOISY_DISMISSAL_RATE` over at least `RULE_QUALITY_MIN_HANDLED` closed outcomes, the same constants behind `GET /rules/quality` — no longer opens tickets; the skip is logged with the rule id. Every other verdict, including `insufficient-data` (new rules keep ticketing), behaves as configured, and an unreadable snapshot gates nothing (logged). The rules page shows `on, held (noisy)` for a gated rule, and `autoTicketGated` joins the `/rules/quality` response only when the served verdict came from the stored snapshot — the live fallback never claims a hold.

## [Unreleased] - IOC matching on flow observations

### Added

- **Known-bad endpoint flags on observed traffic** (phase C): the flow-log analyzer looks up the remote senders it aggregated against the `ThreatIndicators` store (the Feodo feed and operator lists share it), bounded at 500 unique addresses per run and best-effort — an unreadable store leaves citations unflagged and never fails the run. Matched citations carry `ioc_contact: true`; the collector lifts that to an `ioc_contact` vertex property (cleared when the next observation has no flagged endpoint), and path scoring treats it as a threat-intel fact (+10, the same flat bonus as a customer indicator match). The attack-graph flags raise it to a risk-level "Known-bad endpoint in observed traffic". Deployment: the analyzer role (shared with the flow analyzer command) gains read-only `dynamodb:BatchGetItem` on the indicator table, pinned by the data-plane test; `THREAT_INDICATORS_TABLE` is the on/off switch (unset = matching off).

## [Unreleased] - Denied spikes on the stored baseline profile

### Added

- **Stored-profile AccessDenied spikes** (phase B): the analyzer's per-principal baseline now carries the denied volume statistics (daily mean and spread over the baseline window) alongside the IP/service/hour history, and a new recent-week query measures each principal+IP's denied total against the profile — expected = max(20, 7 × (mean + std)); the fixed floor alone during cold start — with score anchors 0.5 + ratio/8 (capped at 1) for the baseline method and volume/(2 × floor) for the threshold method. Records carry `deviation_score`/`deviation_method`/`baseline_sample_days`/`baseline_expected` and flow into the blast-radius joint factor. The per-day detector keeps its own day-granular comparison and runs first: pairs it already flagged are skipped, so one incident never writes twice. The baseline activity query (and the stored item) gains the denied counts; items stored before the fields existed read as zero until the next refresh.

## [Unreleased] - Access page: Cognito members

### Added

- **Group members on the access page** (phase A): with a Cognito pool wired, `GET /access` reads each role group's members (`cognito-idp:ListUsersInGroup`, capped at 100 per group with `membersTruncated`) and the page lists them as Email / Role / Group rows, with a muted status note for disabled or unconfirmed users. When the pool is absent or the read fails, the response degrades to the same group→role model with `membersUnavailable: true` and the page says why members are missing. The IAM widening is the single read action on the home user pool, pinned by the data-plane Terraform test; the route stays Admin-only.

## [Unreleased] - Readable-secrets card

### Added

- **`GET /identity/readable-secrets/{principal}`** (Viewer+): IAM role/user/group, Lambda function, or EC2 instance ARNs only (400/404 otherwise). The subject's identity policies, together with its groups' (a user) or its role's (a workload), are judged in the subject's own account: an Allow from any grants, an unconditional Deny from any refuses, and each grant carries the group/role it comes `through`; conditions, permission boundaries, SCPs, key policies, and resource policies are not evaluated. Names and ARNs only, pending-deletion secrets excluded. The resources page gains the **Secrets it can read** card for those five labels — broadest grants first, with the via group/role, scope badges, and explicit states for a workload with no role in the graph or nothing readable. The graph reads (`secretSubject`, `identityReaderRows`, `accountSecrets`) land on our generalized reader-rows matcher from slice 3b.

## [Unreleased] - Flow analyzer on the shared Athena loop

### Changed

- The flow-log analyzer now runs on `lambdas/shared/athena-query.ts` (start/poll/page) instead of its own copy, completing the tier-2 #11 dedupe; the shared module gains `runAthenaRows` (the whole loop for callers that do not need the execution id), which the CloudTrail analyzer's wrapper now delegates to. Behavior is unchanged apart from the abort message, which is the shared `Athena analysis aborted` for both analyzers.

## [Unreleased] - Access page (RBAC assignment model)

### Added

- **`GET /access`** (Admin+): the RBAC assignment model as configured — the Cognito groups mapped to each role (most privileged first, from the same table `userRole()` reads), the default a trusted sign-in gets, and the domain the deployment restricts sign-ins to (empty when unset). Config-derived like the fork's email allowlists; membership stays in Cognito and is deliberately not listed. The UI gains an admin-only **Access** entry under Connectors (`sectionsFor` now hides `adminOnly` routes below Admin), and the page renders the group-to-role table plus the domain floor and where membership is managed; a non-admin who reaches the URL sees the admins-only notice. `trustedEmailDomain()` is extracted from the auth middleware so the route publishes exactly the policy `isTrustedEmail` enforces.

## [Unreleased] - Rule-quality snapshot store

### Added

- **Persisted rule-quality snapshots** (gap-plan tier-2 item #8): each risk run writes the latest per-rule quality (open/suppressed/resolved counts, dismissal and corroboration rates, verdict) to a new `rule_quality` table — one row per rule, overwritten each run, stamped with `evaluatedAt`. `GET /rules/quality` serves the latest snapshot and its timestamp, ranked noisy-first exactly as before, and falls back to the live computation when no snapshot exists yet or the store is unreadable; a snapshot failure is logged and never fails the risk run. Deployment: table (CMK, PITR, deletion protection), rule-runner write and API read in IAM, `RULE_QUALITY_TABLE` through Helm (now schema-required), Terraform outputs/helm_values wiring, and tftest pins for the table shape and both roles. The ticketing gate does not read the snapshot yet — wiring measured quality into auto-ticketing stays a calibration follow-up.

## [Unreleased] - Scheduled intel feeds (CISA KEV + Feodo C2)

### Added

- **Scheduled threat-intel feeds** (gap-plan tier-2 item #7): two EKS CronJobs import public intelligence into the same `ThreatIndicators` store the operator lists use, so the existing rule-runner matching (known-exploited CVE membership and IP matches on paths) picks them up with no new consumer. `threat-intel` fetches abuse.ch's Feodo Tracker C2 blocklist by default and writes its IPv4 indicators (45-day TTL); `vulnerability-intel` fetches CISA's Known Exploited Vulnerabilities catalog and writes its CVE ids as known-exploited membership (90-day TTL). Both are fail-closed — an empty, malformed, or all-invalid feed throws and writes nothing — and the feed URL comes only from deployment configuration (`THREAT_INTEL_FEED_URL` / `KEV_FEED_URL`, defaulting to the public feeds), never from an invocation event: a caller-supplied URL fetched server-side is an SSRF primitive. `threat-intel` ships active; `vulnerability-intel` ships suspended so the scoring change is opted into. Both run as the rule-runner service account, which already owns the table (no IAM change), and runtime commands `threat-intel`/`vulnerability-intel` run the same code as the Lambda handlers.

## [Unreleased] - Pending-deletion secret guard

### Added

- **Secrets scheduled for deletion** (gap-plan tier-2 item #9): the collector lists secrets with `IncludePlannedDeletion` and records `deleted_date` from the ListSecrets entry alone — DescribeSecret and GetResourcePolicy are skipped for them, since a delete-pending secret cannot be read and those calls could fail the stage. A restored secret clears the mark at its next collection. Risk-engine rules (RULE-005's Internet→crown-jewel path and the RULE-010/032/033 secret shares), the KH-PATH-1 compliance control, the API's attack-path search hops, and reader-count matching all skip vertices with `deleted_date` through one shared `NOT_PENDING_DELETION` predicate: a secret nobody can read is neither a rule target nor a path hop.
- **Whole-program test typechecking** for `@khalifa/risk-engine` and `@khalifa/integrations` (tier-2 item #10): their `typecheck` scripts now use `tsconfig.test.json`, which includes test files (the build config excludes them), so test code is typechecked in CI.

## [Unreleased] - Stored UEBA baselines and scored secret reads

### Added

- **Stored per-principal behavior baselines** (gap-plan slice 4b): the analyzer aggregates each principal's own history — source IPs, services, hour-of-day activity and active days — over the baseline window (the analysis window minus the recent week) and stores the profile in the `BehaviorBaselines` table (TTL 120 days; Helm `config.behaviorBaselineTable`, now required). The recent week's Secrets Manager reads are then measured against the stored profile in code rather than by a per-run SQL join: a read from an IP outside the principal's history scores 0.5, +0.25 when the hour has no baseline activity, +0.25 when Secrets Manager was never used in the window (capped at 1). Cold start — fewer than 30 active days — falls back to the fixed 30-day margin, and a principal with no stored history claims nothing. Records carry `deviation_score`, `deviation_method`, `baseline_sample_days`, and the `off_hours`/`new_service` flags, and the stored score feeds the blast-radius joint factor. A failed refresh falls back to stored items while fresh; an unreadable store leaves the fixed thresholds in charge. The AccessDenied detector keeps its own per-day comparison (its single-day sensitivity is deliberate); moving it onto the stored profile is a follow-up.
- **Shared Athena run-loop** (`lambdas/shared/athena-query.ts`): the analyzer's start/poll/page loop, extracted so the flow analyzer can run the same loop instead of a second copy (tier-2 item #11).

## [Unreleased] - Analyzer blast-radius weighting

### Added

- **Joint-scored CloudTrail deviations** (gap-plan slice 4a): the analyzer reads each deviation-bearing principal's CIEM blast radius from the graph the policy evaluator keeps current — `admin`/`escalates` (weight 1), `unknown` (0.75), `none` (0.5) — and stamps `principal_blast_radius` and `deviation_factor` (deviation × weight) on the ACCESS_DENIED_SPIKE and AI_INVOCATION_* anomaly vertices, so a deviating principal that is admin, or can escalate to one, ranks above one that is not. The read is fail-soft: an unreadable graph or a principal missing from it leaves the radius `unknown` (the documented middle weight), never a silent `none` that would flatten the ranking; the SigV4 connection closes when the run ends so the one-shot EKS CronJob pod exits. The reader is injectable so tests never touch Neptune. IAM: the analyzer role gains read-only `neptune-db:ReadDataViaQuery`/`GetEngineStatus` on the cluster, pinned by the data-plane Terraform test.

## [Unreleased] - Data-security UI

### Added

- **Data-security pages** (gap-plan slice 3c): `/data` is a catalogued overview — search, category and severity filters, per-type summaries with category/sensitivity/frameworks, tag-gap and staleness signals, open data issues by severity, and scan-coverage groups (Macie/regex/none/failed, with failure reasons and drill-down dialogs; truncated groups say so). `/data/detail?arn=` shows one bucket or function: the finding with its data types and counts, confidence and sample size, the tag gap and freshness, the issues that name it, the match locations with validated console links (object keys or variable names, never values), and the ranked **where to look** hints. Reader counts reuse the shared readers card. A **Data security** entry appears in the Inventory nav. Hygiene: the fork-specific `together_api_key` label and an internal fixture bucket name were dropped on the way in. Deferred: the `/identity/readable-secrets` card (a separate secrets-UI feature).

## [Unreleased] - Data-security API

### Added

- **Data-security endpoints** (gap-plan slice 3b): `GET /data-security` lists assets with DSPM findings or a sensitive tag — data types and counts only, never values — with per-type summaries (category, sensitivity, frameworks), open-issue counts by severity for the data rules, and scan coverage by engine (`macie`/`regex`/`none`/`failed` with a fixed error-type set; Lambda functions tracked separately). `GET /data-security/{arn}` (S3 bucket or Lambda function only; 400 otherwise, 404 when neither collected nor tagged) adds the asset's finding, staleness (not refreshed by a recent scan), the tag gap (`untagged` or `under-classified`), the open data issues that name it, identity-policy reader counts (object reads vs function-configuration reads, judged in the asset's own account — bucket policies are deliberately not evaluated), and the stored match-locations JSON for the UI to validate. Both are Viewer+ and documented in OpenAPI. Supporting changes: the collector stamps `grants_data_read` on policy statements (`s3:GetObject`/`GetObjectVersion`, `lambda:GetFunction`/`GetFunctionConfiguration`, wildcard-aware), and the secret-readers service generalizes to `ReadAccess` so one matcher serves secrets and data readers (defaults unchanged). The data-security UI is the next slice.

## [Unreleased] - DSPM scan model: locations, coverage, and reconcile

### Added

- **DSPM model parity for the data-security surface** (gap-plan slice 3a): findings now carry capped `locations` — bucket object keys or environment variable names, at most 10, with control/bidi-override characters and over-long refs dropped, and never the matched values — and every scanned bucket and function gets a `DataScanCoverage` vertex (a `COVERS` edge; engine, failed engine, and a fixed-set `error_type`, with the failure fields explicitly cleared by a later success). A complete scan run reconciles its `dspm-findings` scope and reports `staleFindingsRemoved`, so data deleted, a bucket untagged, or a function gone no longer lingers as a finding; a budget-truncated or lambda-persist-failed run keeps earlier findings. Event-driven S3 scans write under `dspm-event-findings` so they can never reconcile the scheduled run's results. Lambda environment variables are now classified per variable, so each match is attributed to its variable name. `packages/risk-engine/src/data-types.ts` adds the shared data-type catalogue (categories, sensitivity, frameworks) for exactly the types the scanner can emit — the fork's much larger detector catalogue, minus its deployment-specific entries, is a separate detector port, and the API/UI that consume this model follow in the next slices.

## [Unreleased] - Trust-center status in the compliance UI

### Added

- **Trust-center view on the compliance pages** (the UI for `GET /compliance/reconciliation/status`): the overview shows published-passing/failing/exception counts, not-published totals, new failures since the last record, the regression table (CIS, control, account, region, resource, why — including `exception expired`), and the accepted-exceptions table with each entry's state (`ACTIVE` / `EXPIRING_SOON` / `EXPIRED` / `UNUSED`); a STALE/MISSING record states that nothing is published. Control pages gain a **Trust center** card: for CIS, the published state beside Security Hub's and Khalifa's statuses with the reason (not allowlisted, missing data, not stable long enough, failing accounts/regions, exceptions) and a "where it fails" detail; for SOC 2 and ISO 27001, every cited control's state with the same reasons. Reasons hover through a new accessible tooltip. Read-only and best-effort: a trust-center read failure leaves the rest of the page intact.

## [Unreleased] - CIS exceptions and regression detection

### Added

- **Accepted CIS exceptions** (`reconciliation.exceptions`, reviewed in the Helm values): a Security Hub control failing on one resource on purpose — with a reason, owner, approver, and dates at most 365 days apart — publishes as `EXCEPTION` (partial, with a "documented and time-limited exception" note) instead of failing, while any failure the exceptions do not cover still publishes FAIL, and the Khalifa-vs-Security Hub comparison is untouched. Exceptions expire from the start of `expiresOn`; an invalid entry stops reconciliation so nothing is published from a bad list. `GET /compliance/reconciliation/status` (staff, Viewer+) lists every exception's state (`ACTIVE` / `EXPIRING_SOON` / `EXPIRED` / `UNUSED`) and the requirements' published states and blockers.
- **Regression detection**: each run diffs the failing findings against the previous record (a newly onboarded account is never flooded; a NOT_AVAILABLE flap does not alert twice) and flags requirements that went PASS/EXCEPTION → FAIL, with `EXCEPTION_EXPIRED` as the reason when an expired exception is behind it. With `ISSUES_TOPIC_ARN` set, the compliance job publishes one `kind=cis-regression` message per run to that topic; a STALE record carries the previous failing set forward so an outage never forgets what was failing.
- **Publishable status now follows the documented Security Hub reference**: the publishable endpoint previously sent Khalifa's own status; `OPERATIONAL.md` has always documented Security Hub's (`FAILED` if any account/Region fails, otherwise `PASSED`), which exceptions require — an excepted failure must publish as partial, and disagreements stay triage-only. The trust-center sync maps `EXCEPTION` to partial, appends the exception note to the requirement's description, and withholds questionnaire answers that cite an excepted requirement (it is not "implemented"). `EXCEPTION` never counts as a passing claim in mapped frameworks: `combinedStatus` takes the worst of the cited controls.
- **Load-bearing edit, deliberate**: `packages/risk-engine/src/cis-reconciliation.ts` gains the exception-aware aggregate, published status, failing-account detail, STALE carry-forward, and `RECONCILIATION_EXCEPTIONS` parsing (`cis-exceptions.ts` / `cis-regressions.ts` are new modules), pinned by the ported exception/regression suites plus new reconciliation, route, status-endpoint, and sync tests.

## [Unreleased] - Collector: container-image links and secret rotation state

### Added

- **ContainerImage → workload links** (RULE-003's image path): image-based Lambda functions are read once more (`GetFunction`) for their stable `image_uri`, and the collector links `ContainerImage --RUNS_ON--> LambdaFunction` when the URI matches the collected repository image (digest- or tag-pinned) — so RULE-003's "critical CVE on a container image running on an exposed workload" can actually match; no links are fabricated for ECS tasks or Kubernetes pods, which are not collected. The member role template and hub home-collection statements gain exactly `lambda:GetFunction` (pin-tested in `collector-role-template.test.ts`); **operator step**: re-deploy the collector role/StackSet.
- **Secret rotation state**: Secret vertices now carry `rotation_pending` (a version stuck `AWSPENDING` without `AWSCURRENT` — a failed rotation that keeps failing until the label is cleared) plus the rotation source (`rotation_lambda_arn`, `rotation_role_arn`, `owning_service`, `next_rotation`, `last_changed`); turning rotation off clears the stale source fields via `clearProperties`. The secrets API carries `rotationPending`, and `/secrets` shows a **Rotation pending** badge. (Ported from the production fork's collector depth; the related `deleted_date` guard and S3 lifecycle reads stay on the porting plan.)

## [Unreleased] - Model-invocation-log baselines

### Added

- **Per-principal invocation-volume baselines** (roadmap layer 2, runtime/behavioural visibility — the first slice of the model-invocation-log item): the CloudTrail analyzer gains an optional input over operator-enabled Bedrock model invocation logs in S3. When `model_invocation_logs_s3_uri` is set, the deploy module creates a Glue table over the invocation-log folder (date-hour partition projection, metadata columns only — prompt and response bodies never reach the analyzer's queries), grants the analyzer role its read permissions, and ships `MODEL_INVOCATION_LOGS_TABLE` through the chart; unset keeps the input off. The analyzer baselines each principal's daily invocation count over 7 days against the 30 before it (mean + 3 standard deviations with a volume floor; cold-start floor of 100/day) and records `AI_INVOCATION_FIRST_USE` when a zero-baseline principal crosses the floor and `AI_INVOCATION_VOLUME_SPIKE` otherwise, with the models seen in the anomaly's detail — expired by the same reconcile as every other analyzer finding. `GET /ai/invocation-anomalies` serves the active rows with an explicit source/coverage statement (an empty list means "not recorded", never "none happened"), and `/ai/shadow` renders them in a **Model-invocation baselines** card. Enablement runbook in `OPERATIONAL.md`. Deliberately not in this slice: failed/denied invocation counts and guardrail interventions (the invocation-log field set for those needs verification before being cited), rule coverage, and MCP exposure.

## [Unreleased] - Vendor register to trust-center subprocessors feed

### Added

- **The trust-center subprocessors feed** (roadmap §5.2, the auth-reviewed follow-up the register shipped with): the publishable endpoint now carries a `subprocessors` list built from the vendor register — flagged, non-terminated vendors only, projected onto four disclosure fields (`name`, `purpose`, `location`, `dpaUrl`), with owner, data classes, renewal dates, statuses, and ids never leaving the API — plus a `subprocessorsLastUpdated` that is the newest register edit among the published rows. The feed rides the same service-token gate as the rest of the publishable payload (`requireTrustCenterSync`) and fails closed: an unreadable or truncated register answers 500 (the sync keeps the previous deployment live) rather than publishing a short list, and an empty array strictly means "register readable and nothing flagged". The sync strictly re-projects the payload, and a present (even empty) feed in `trust.config.json` replaces the hand-maintained `site.config.json` list downstream, so the page can only ever say "None" when the register itself is readable and empty; the existing sanitization tripwires run over the feed before the build, and the build rejects malformed entries or non-http(s) DPA links. Installs that do not wire `VENDOR_REGISTER_TABLE` keep their site-config list unchanged. **Operator step**: if `site.config.json` lists subprocessors manually, flag those vendors in `/vendors` before the first sync after upgrading — an empty feed renders an explicit "None".

## [Unreleased] - ISO 27017/27018 mapped frameworks

### Added

- **ISO/IEC 27017:2026 and ISO/IEC 27018:2025 as mapped frameworks** (roadmap §5.5, completing the framework expansion): the 2026 edition of 27017 restructured onto ISO/IEC 27002:2022, keeping four dedicated cloud controls (`5.38`, `5.39`, `8.35`, `8.36`) and folding the 2015 CLD guidance into the 27002 controls (`8.2`, `8.9`, `8.16`, `8.20`, `8.22`). Six are mapped where canonical controls genuinely evidence them: `8.2` (privileged access), `8.9` (configuration and VM hardening), `8.16` (monitoring), `8.20` (network security), `8.22` (segregation), `8.36` (unauthorized cloud-service detection, via the shadow-AI control). ISO 27018:2025 retains Annex A and maps the two controls with configuration evidence: `A.11.4` (data on media leaving the premises) and `A.11.6` (encryption in transit). Its remaining Annex A controls are contractual/privacy obligations no configuration control evidences, so nothing there is claimed — the dedicated 27017 controls our evidence cannot reach (`5.38`, `5.39`, `8.35`) are likewise absent rather than implied. Reviewed `why` per requirement, golden list pinned in `framework-citations.test.ts`; both derive from the same canonical assessment pass (no new evaluators, no new evidence rows). `/compliance/frameworks` now lists eleven frameworks; mapped requirements total 77 → 85; the trust-center sync, questionnaire, UI framework names, and MCP tool guidance carry the new sections.

## [Unreleased] - Remediation snippets per issue

### Added

- **Deterministic remediation snippets per issue** (roadmap §5.6): `GET /issues/:id` now carries `remediation` — a curated, per-rule set of AWS CLI / Terraform snippets rendered from the issue's own resources where an identifier can be derived safely (`IamUser`, `AccessKey`, `SecurityGroup`, `S3Bucket`, `RdsInstance`, `KmsKey`, `EksCluster`, `Vpc`, `Ec2Instance`, `LambdaFunction`, `AiNotebook`, `AiAgent`), with explicit `<placeholder>`s otherwise. Substituted values pass a conservative allowlist first, so a resource name can never smuggle shell metacharacters, quotes, or whitespace into a command — hostile values fall back to placeholders (pin-tested). Eighteen rules have curated snippets (RULE-002, -007, -008, -011, -013, -014, -015, -017, -019, -024, -025, -026, -027, -028, -031, -038, -039, -040) with the golden coverage list pinned in `remediation.test.ts`; stateful or judgement-heavy rules keep the one-line hint and no commands rather than inventing one. The issue page shows a **Remediation snippets** card (per-snippet copy buttons) next to the existing fix simulation, which stays the tool for ranking attack-path hops. Advisory only — nothing is ever applied by Khalifa, and auto-ticketing remains gated by `/rules/quality`.

## [Unreleased] - NIST CSF 2.0 mapped framework

### Added

- **NIST CSF 2.0 as a mapped framework** (roadmap §5.5): 16 curated subcategories — the IDENTIFY/PROTECT/DETECT outcomes Khalifa can evidence from configuration (`ID.AM-01`, `ID.RA-01`, `ID.RA-03`, `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.PS-01`, `PR.PS-04`, `PR.IR-01`, `DE.CM-01`, `DE.CM-09`, `DE.AE-02`, `DE.AE-03`) — cited to the canonical controls in `framework-citations.ts` with the reviewed `why` recorded per requirement, under the same load-bearing mapping discipline as the other mapped frameworks (golden list pinned in `framework-citations.test.ts`; the file is edited deliberately). Requirements derive from the same canonical assessment pass (no new evaluators, no new evidence rows). GOVERN, RESPOND, and RECOVER subcategories are deliberately unmapped: no canonical control evidences them, so nothing there is claimed. Mapped requirements total 61 → 77; `/compliance/frameworks` now lists nine frameworks; the trust-center sync, questionnaire, UI framework names, and MCP tool guidance carry the new section.

## [Unreleased] - KSPM-lite for EKS

### Added

- **EKS cluster depth** (roadmap §4.4): the `eks` stage (now `lambdas/collector/src/eks.ts`, with tests) reads beyond the cluster endpoint facts — **control-plane logging** (`logging_types_enabled`), **envelope encryption** (`envelope_encryption_enabled` + KMS key ARNs), the cluster **OIDC provider ARN** (the exact value IRSA role trusts name: roles already carry `TRUSTS` edges with `principal_type: 'Federated'`, so IRSA joins need no new edge), platform version and status, and every **addon** (`EksAddon` vertices: version, status, publisher, health issues; `HAS_ADDON` edges) and **managed node group** (`EksNodeGroup`: AMI and capacity type, instance types, release version, scaling bounds, `node_role_arn`, health; `HAS_NODE_GROUP` edges). Children or clusters deleted mid-collection are skipped; unexpected read errors fail the stage as coverage, never a hollow success. The member role template and the hub's home-collection statements gain exactly `eks:ListAddons`, `eks:DescribeAddon`, `eks:ListNodegroups`, `eks:DescribeNodegroup` (pin-tested); re-deploy the collector role/StackSet so member accounts grant them.

## [Unreleased] - Issue case management

### Added

- **Issue assignee and comments** (roadmap §4.3): issues now carry a case-management owner and an append-only comment thread, both written through targeted repository updates so rule re-runs never clobber them. `PUT /issues/:id/assignee` (Analyst+) sets a free-form owner (typically an email; the assigning actor and time are recorded) or clears it with `null`; resolved issues refuse the write (409). `POST /issues/:id/comments` (Analyst+) appends a comment (1–2000 characters, actor from the verified token); the thread keeps its newest 50 entries via a guarded read-modify-write that retries once, so two simultaneous commenters do not lose an entry (a losing second attempt answers 409). Stored values are re-validated on read and malformed ones dropped. The issue detail page renders an Ownership block (assign/clear for Analyst+) and the comment thread with a post form; Viewers see the case state without controls. Both operations are in the OpenAPI document.

## [Unreleased] - CloudFront coverage

### Added

- **CloudFront collection** (roadmap §4.5, "completes the exposure story"): a new global collector stage (`cloudfront`) reads distributions read-only (`cloudfront:ListDistributions` + per-distribution `cloudfront:GetDistributionConfig`, `GetDistributionConfig` scoped to distribution ARNs) and writes `CloudFrontDistribution` vertices — status/enabled, domain and aliases, origin domains, **OAC/OAI ids**, **WAF web ACL attachment**, TLS minimum, logging bucket, price class — with `OWNS` edges from the account root and per-stage coverage in `/data-sources`. Enabled distributions are exposure-flagged (`is_internet_facing` → `is_internet_exposed`), so they appear in exposed inventory and findings can attach to them (the Security Hub/Inspector post-passes see the new vertices). **Origin relationships stay properties, not edges, on purpose**: an S3 origin behind OAC/OAI leaves the bucket private, and a traversable distribution→bucket edge would claim exposure the bucket does not have — an OAC-aware edge or rule can consume the properties later, under its own review. The member `SecurityGraphCollectorRole` template and the hub's home-collection statements gain exactly the two read actions (re-deploy the role/StackSet for member accounts); the template test pins them.

## [Unreleased] - Phase 6 response execution (slice 6b-2c)

### Added

- **Response execution** (`responseExecutor.mode: execute`, off by default): the reviewed first executor — `iam:UpdateAccessKey(Status='Inactive')` on the single key an approved, unexpired `deactivate-iam-access-key` proposal names (`docs/phase6-action-deactivate-iam-access-key.md`). Per proposal: atomic claim (`approved + unexpired → executing`, single-use under races), AssumeRole of the member executor role with the dedicated ExternalId plus a `GetCallerIdentity` account check (fail closed on any mismatch), **live** freshness (key exists and is Active on the named user, the key id is tied to the same user, last-active-key guard unless the proposal carries `allowLastActiveKey: 'true'`), the one mutation, then post-verification. Outcomes: `succeeded` (post-verified), `failed` (reason in `result`; the approval is consumed — re-propose if still warranted), and the distinct `succeeded` + `verified: 'unavailable'` case (mutation acknowledged, verify read failed) alerted as `executed-unverified`. Caps per trailing 24 h: ≤5 executions per account, ≤20 globally (blocked proposals stay `approved`); concurrency 1. Every terminal outcome records `executedAt`/`result`/`rollbackNote` (manual rollback is one `UpdateAccessKey Status=Active` call) and publishes to the issues SNS topic; alert failures are counted and logged, never silencing an outcome. Verify mode now records **live** verdicts when the member role is configured (graph fallback otherwise). New member template `templates/SecurityGraphResponseExecutorRole.yaml` (exactly `iam:GetAccessKeyLastUsed`, `iam:ListAccessKeys`, `iam:UpdateAccessKey` on `user/*`, trusted via the dedicated ExternalId), the hub role gains `sts:AssumeRole` on the fixed member role name and `sns:Publish` (its complete action union is pin-tested in the module tests), and the data module creates the `<name_prefix>-khalifa/response-executor` secret (`EXECUTOR_EXTERNAL_ID`); chart values/schema/template and OPERATIONAL runbook cover the enablement sequence (member template → ESO entry → verify window → execute).

## [Unreleased] - Phase 6 response executor, verify mode (slice 6b-2b)

### Added

- **Response executor (verify mode)**: new `response-executor` runtime command and Deployment with its own IRSA role (`responseExecutor.mode: off|verify`, default `off`). It polls the proposals table for approved, unexpired `deactivate-iam-access-key` proposals and records a **graph-based pre-check** once per proposal (`verifiedAt` + `verification { outcome: ready|blocked, reasons, source: 'graph', checkedAt }`): the key exists and is `Active`, its owning user is present, and the last-active-key guard is honored (refused unless the proposal carries `target.params.allowLastActiveKey: 'true'`). **It cannot mutate anything**: this slice holds no member-role assumption, no `iam:*` grants, no SNS publish — the role reaches only the proposals table (`GetItem`/`UpdateItem`/`Scan`) and the graph (read), and execution ships in the separately reviewed 6b-2c slice behind its own kill switch. The API surfaces the verification on `GET /response-proposals/:id` and the proposal detail UI renders it (`ready`/`blocked` with reasons, plus the explicit "pre-check only — nothing executes" statement). Also adds the shared `gremlinLiteral` helper for building queries from stored data. Network policies and the module's egress component lists include the new `response-executor` workload.

## [Unreleased] - Phase 6 first executor design note

### Added

- **Action design note: deactivate one IAM access key** (`docs/phase6-action-deactivate-iam-access-key.md`, the §4.1(5) hard gate before any executor ships): the exact primitive (`iam:UpdateAccessKey` → `Inactive` on the key named by the proposal's synthetic graph ARN), the claim → live-freshness → mutate → post-verify flow with distinct outcomes (succeeded / failed / succeeded-with-unverified-read, each alerted), fail-closed freshness checks including an assumed-identity account check, the last-active-key guard (refused unless the proposal explicitly opts in), caps (≤5/account/24 h, ≤20/24 h global, concurrency 1, kill switches, dry-run until enabled), the hub IRSA role and member CloudFormation template with exact IAM statements and a dedicated ExternalId, SNS alerting to the operator, manual rollback with a recorded note, and the required test matrix. The defend-loop doc's §7 records the operator decisions given 2026-11-30 (Admin-only single-use approvals, this action first, the caps above, SNS alerting; snippet-PR egress remains open). Rollout slices: 6b-2b verify mode (graph-only, no member IAM), then 6b-2c live execution behind the kill switch.

## [Unreleased] - Phase 6 response proposals UI (slice 6b-1)

### Added

- **Response proposals in the UI** (`/response-proposals`, nav entry added): the list shows every proposal newest-first with status (`proposed`/`approved`/`denied`/`expired`), target, expiry (flagged when passed), and requester; Analyst+ gets the propose form (catalogue action, exact target, required reason, optional originating rule and expiry) with the **no-executor statement part of the surface**, not just the docs. The detail page shows the target with a resource link, the reason, the full status history, and — for **Admins only** — the single-use **Approve/Deny** buttons with an optional note (Analyst/Viewer see "Admin approval required"; expired proposals state they cannot be decided). Display gating is cosmetic; the API's role floors and conditional write remain the enforcement. This completes 6b-1 (backend in the previous entry); executors remain gated on per-action design notes plus the design doc's §7 operator answers.

## [Unreleased] - Phase 6 response proposals, backend (slice 6b-1)

### Added

- **Response proposals (shadow mode, backend)**: `GET/POST /response-proposals` and `POST /response-proposals/:id/approve|deny` — Analyst+ records a candidate remediation from the v1 catalogue (`notify-owners`, `draft-remediation-pr`, `deactivate-iam-access-key`, `revoke-role-sessions`, `remove-security-group-ingress`, `apply-s3-public-access-block`) against an exact target (`accountId`, `resourceArn`, bounded flat params), with a required reason, optional `ruleId`/`issueId`, and a **mandatory expiry** (default 72 h, at most 30 days). **Admin only** approves or denies it **exactly once** — a conditional write on status + expiry keys the decision, so concurrent approvers cannot double-decide and already-decided/expired proposals answer 409; Viewer+ reads. Server-generated time-sortable ULIDs are the ids; every transition appends to an immutable-in-practice status history; proposed and approved proposals past expiry read as `expired` without rewriting the row. **No executor exists**: there is no execute endpoint, nothing touches AWS, and the OpenAPI document says so on every operation. Decision fields are unified (`decidedBy`/`decidedAt`/`decisionNote`) so denials record who/when/why exactly like approvals. Terraform adds the `response-proposals` table (PITR, CMK, deletion protection) with `helm_values.config.responseProposalsTable`; chart config/schema/test values updated. UI lands as the next half of 6b-1; executors remain gated on the design doc's §7 operator answers plus a per-action design note.

## [Unreleased] - Phase 6 ingress coverage statements (slice 6a-3)

### Added

- **Ingress heartbeat + coverage statements**: the `detection-ingress` worker now rewrites one operational-only graph vertex — `DetectionIngressHeartbeat` (`arn:aws:khalifa:<region>:<home account>:detection-ingress/heartbeat`, timestamps and source names only, never event content) — through the graph-writer service on startup, immediately for its first recorded event, and at most once per 10 s afterwards; failed writes are counted (`heartbeat.writes`/`heartbeat.failures`) and never break processing. The API reads it into an `ingress` block (`{ enabled, sources, lastEventAt, lagSeconds, note }`) on `GET /issues`, `GET /attack-paths/search`, the attack-path simulation, and `GET /ai/shadow` — an absent heartbeat states the scheduled-cadence fallback explicitly ("nothing about the data is missing, it just appears later"), connected-but-no-events says exactly that, and an unreadable graph is a stated read failure. The UI renders the statement on the issues list, the attack-path explorer, attack scenarios, and the shadow-AI coverage card.
- **Network policy completion**: `detection-ingress` and `targeted-rerun` are now in the chart's per-component egress policies (DNS, in-VPC Neptune, public 443 per the module's lists) and `detection-ingress` is allowed to reach graph-writer for the heartbeat; the schema's component enum and the module's `networkPolicies.egressCidrs` component lists gain both names. The detection-ingress Deployment mounts the existing collector/graph-writer secret references like the other writers.

## [Unreleased] - Phase 6 targeted re-runs (ingress slice 6a-2, consumer)

### Added

- **Targeted re-runs**: the `detection-ingress` worker now enqueues a bounded message (≤25 finding ids, ≤50 resource ids, one per batch, no timestamps so FIFO content deduplication collapses repeats) when a RULE-018 hint is **already collected into the graph**; `runnableFindings`, `enqueued`, `withheld` (queue unset) and `sendFailures` are counted and logged. A new `targeted-rerun` runtime command drains the `<name_prefix>-khalifa-targeted-rerun.fifo` queue (new Terraform queue + DLQ, KMS, redrive, no queue policy — same-account workload roles only, mirroring the recompute queue) and runs exactly the named rules via a new `RiskRuleRunner.runRules(ruleIds)` — same run context as `runAllRules` (detector labels and coverage level resolved once) but without the posture-trend snapshot, which describes the whole backlog. Runs are idempotent issue upserts, bounded by `TARGETED_RERUN_MIN_INTERVAL_SECONDS` (default 300): messages inside the interval, and messages whose run failed or errored, are **left for redelivery** (not dropped); malformed messages and messages naming only unknown/disabled rules are counted and deleted; three receives land in the DLQ. Chart: `collection.targetedRerunQueueUrl` gates the Deployment (rule-runner IRSA role, which gains receive/delete on the queue; the evaluator role gains send). The graph itself still updates only on the collector's schedule, so a targeted collection trigger is deliberately not built yet — `findingsInGraph`/`runnableFindings` counters measure whether one is needed. Docs: OPERATIONAL runbook extended, README env rows, data-module README.

## [Unreleased] - Phase 6 detection ingress mapping (slice 6a-2)

### Added

- **Read-only finding→resource mapping (detection ingress shadow)**: the `detection-ingress` worker now also maps each validated Security Hub finding against the live graph — id lookups only (vertex ids are resource ARNs), chunked at 50 ids — and reports shadow counters for the targeted re-run slice: `findingsMapped`, `findingsInGraph` (collection lag: how often the event's finding is already collected), `mappedResources`/`unmappedResources` (finding→resource pairs), `exposedMappedResources`, `rule018Hints` (findings matching RULE-018's predicates through an exposed primary resource), `skippedFindings`, and `failures`. Per batch the mapping is capped at 200 findings and 500 distinct resource ids; skipped findings are counted, a failed read counts a failure, and neither ever holds messages for redelivery (deletion precedes mapping). Nothing is enqueued or executed — evaluation cadence is unchanged. `NEPTUNE_ENDPOINT` is now required for the command (already present in the chart's config ConfigMap), the worker reuses the policy-evaluator IRSA role's existing Neptune read grant (no IAM delta), query literals are escaped, and ids carrying control characters are skipped rather than embedded. OPERATIONAL.md's detection-ingress runbook documents the counters and caps.

## [Unreleased] - Phase 6 detection ingress (shadow mode)

### Added

- **Detection ingress shadow mode (slice 6a-1, `docs/phase6-defend-loop.md` §3.5)**: a FIFO queue + DLQ and a new `detection-ingress` runtime command that drains it, validating Security Hub finding envelopes (`source: aws.securityhub`, `detail-type: Security Hub Findings - Imported`) and **counting only** — accepted/rejected envelopes, findings, unmapped findings, parent-scope (unverified) findings, and rejection reasons. Nothing is written to the graph, no rule runs, and nothing is forwarded; the slice exists to prove the wiring before any behavior is attached. Bounds: at most 100 findings per message and 200 resources per finding; malformed envelopes and findings are counted, logged, and deleted (redelivery cannot improve them), while an unexpected processing error leaves the message for SQS redelivery and the DLQ after three receives. The queue policy is fail-closed: only the exact EventBridge rule ARNs listed in the new `detection_ingress_event_rule_arns` module variable may send, and an empty list leaves no way in. Chart wiring: `collection.detectionIngressQueueUrl` gates the `detection-ingress` Deployment, which reuses the policy-evaluator IRSA role (that role gains receive/delete on the queue); the OPERATIONAL runbook covers the operator's EventBridge wiring. Evaluation cadence is unchanged until the later slices: the scheduled pipeline remains the only path, and no surface claims near-real-time coverage yet.

## [Unreleased] - Phase 6 design and safety review

### Added

- **Defend-loop design and safety review** (`docs/phase6-defend-loop.md`): the Phase 6 plan, grounded in what already exists (operator-wired EventBridge → FIFO → incremental collector → bounded recompute; single-rule runs; the access-review decision pattern). Part 1 proposes near-real-time detection ingress — Security Hub/GuardDuty findings as **triggers only** (never direct graph writes), with dedup, caps, DLQ/heartbeat/lag alarms, honest coverage statements, and the scheduled pipeline as the floor. Part 2 proposes approval-gated response playbooks: server-side proposals with mandatory expiry, Admin-only single-use approvals, execution that re-verifies freshness, shadow-first rollout, per-action design notes, daily caps and kill switches, and an explicit excluded list. The safety review treats the loop itself as an attack surface (weaponized remediation, forged/replayed approvals, confused deputy, stale evidence, ingress spoofing, approver identity) with required mitigations and tests. No code; the open questions at the end need operator decisions before implementation.

## [Unreleased] - Questionnaire knowledge base (Phase 5)

### Added

- **Reviewed questionnaire answers**: copying `trust-center/questionnaire.config.example.json` to `trust-center/questionnaire.config.json` (path overridable with `QUESTIONNAIRE_CONFIG_PATH`) adds deployment-owned question/answer entries to `questionnaire.json`, each citing published requirements (`CIS_AWS_FOUNDATIONS:1.5`, `ISO27001:A.8.24`, …). An answer is published **only while every cited requirement is currently implemented and publishable**; anything else is withheld by id with the reason and the answer text never reaches the output — fail-closed, so a claim cannot outlive the posture that backs it. Structural problems (bad JSON, unknown framework, missing fields, duplicate ids) fail the sync rather than publishing a thinner answer sheet; a missing file leaves the answer sheet unchanged. The identifier sanitizer still runs over the final answer sheet, so a pasted account id trips the build.

## [Unreleased] - Access reviews UI

### Added

- **Access reviews in the UI** (`/access-reviews`, in the Risks nav section): the list shows status, due dates (flagged when passed), scope size, and decided/pending progress; Analyst+ gets a create form (name, optional due date, covered principal ARNs one per line with a live count). The detail page runs the campaign: header quick actions move a draft to **active** and an active review to **completed** (capturing the server-side evidence snapshot), an editable scope form handles everything else, and while active every principal row carries **Approve / Revoke / Abstain** buttons that record the decision against that exact principal. Completed reviews render the snapshot — decision counts and the per-principal graph facts (existence, label, admin flag) — and are read-only, with a two-step delete throughout. Writes go through the existing Analyst-gated API; UI gates are display-only.

## [Unreleased] - Access reviews (Phase 5)

### Added

- **Access review campaigns**: a review covers 1–200 IAM user/role ARNs (shape-validated, deduplicated), carries a name, description, status (draft/active/completed) and optional due date, and accepts **one reviewer decision per covered principal** — `approve`, `revoke`, or `abstain`, with a bounded note, attributed to the verified caller. Decisions are only meaningful **while the campaign is active** (409 otherwise) and only for covered principals (400 otherwise), so a decision can never point outside the campaign's scope; dropping a principal from the scope drops their decision with it.
- **Completion evidence snapshot**: moving a campaign to `completed` performs one bounded graph read of every covered principal and stores, in the same write, per-principal facts (existence, label, admin flag) plus decision counts — an audit trail of what the reviewed access looked like at closure. A graph-read failure **fails the completion** (no hollow summary). The snapshot lives in the campaign record: the API can only read the compliance evidence table, so writing there would have weakened that split; post-campaign re-evaluation against later graph states is a follow-up the snapshot enables.
- **API**: `GET/POST /access-reviews`, `GET/PUT/DELETE /access-reviews/:id`, `POST /access-reviews/:id/decisions` — read Viewer+, write Analyst+; slug ids, 409/404 semantics, derived `decided`/`pending` counts. New OpenAPI "Access reviews" tag. Stored in a new `access-reviews` DynamoDB table (PITR, CMK encryption, deletion protection, API-only IAM) surfaced as `accessReviewsTable` → `ACCESS_REVIEWS_TABLE`.

## [Unreleased] - Vendor register UI

### Added

- **Vendor register in the UI** (`/vendors`, in the Risks nav section): the list shows category, status, the subprocessor flag, owner, renewal dates (flagged when passed), and the derived next review (flagged when overdue); Analyst+ gets a create form (name + category) and the detail page adds the full edit form — purpose/location disclosure fields, an https DPA URL, data classes, a subprocessor checkbox that **blocks saving until purpose and location are filled** (mirroring the server rule), renewal date, and review cadence/last-reviewed — plus a two-step delete. The DPA link opens in a new tab with `rel="noopener noreferrer"`. Writes go through the existing Analyst-gated API; the UI gates are display-only.

## [Unreleased] - Vendor register (Phase 5)

### Added

- **Vendor register backend**: third-party relationships over the same pattern as the risk register — name, category (cloud/ai/security/saas/infrastructure/other), purpose, location, an **https** DPA link, data classes, owner, status (active/under-review/terminated), renewal date, review cadence (1–365 days, default 365) with a derived `nextReviewAt`, and a `subprocessor` flag for the trust center that **requires purpose and location** — a listing can never be a bare name. CRUD at `/vendors` (read Viewer+, write Analyst+; slug ids, 409/404 semantics, malformed ids never reach the store); stored in a new `vendor-register` DynamoDB table (PITR, CMK encryption, deletion protection, API-only IAM) surfaced as `vendorRegisterTable` → `VENDOR_REGISTER_TABLE`. New OpenAPI "Vendors" tag. (Consuming the register from the trust-center sync — which runs on the service-token surface — is a follow-up with its own auth review.)

## [Unreleased] - Risk register UI

### Added

- **Risk register in the UI** (`/risks`, in the Risks nav section): the list shows category, status, owner, inherent/residual levels with scores, and the next review date flagged when overdue; Analyst+ gets a create form (title plus inherent 1–5 ratings) and the detail page adds the full edit form — residual-assessment toggle, treatment with a conditional acceptance date (save stays disabled until it is set for `accept`), review cadence and last-reviewed date, linked issue ids (rendered as links) and canonical control ids (badges) — plus a two-step delete. Writes go through the existing Analyst-gated API; the UI gates are display-only, as elsewhere.

## [Unreleased] - Risk register (Phase 5)

### Added

- **Risk register backend**: risk objects over the collected estate — title, description, category (security/compliance/privacy/operational/ai), owner, status (open/monitoring/accepted/closed), 1–5 likelihood × impact **inherent and residual** ratings with scores and levels derived on read, treatment (mitigate/accept/transfer/avoid), **acceptance with a mandatory future expiry** (≤ 3650 days, required exactly when the treatment is accept), review cadence (1–365 days, default 90) with a derived `nextReviewAt`, and links to issues and canonical controls (unknown control ids are rejected against the catalogue). CRUD at `/risks` (read Viewer+, write Analyst+; slug ids derived from the title, 409 on collision, 404 on malformed/missing ids); stored in a new `risk-register` DynamoDB table (PITR, CMK encryption, deletion protection, API-only IAM) surfaced as `riskRegisterTable` → `RISK_REGISTER_TABLE`. New OpenAPI "Risks" tag covering all five operations.

## [Unreleased] - AI use-case registry UI

### Added

- **AI use-case registry in the UI**: `/ai/use-cases` lists the registry (status, owner, risk tier, asset counts, updated) beside a coverage card that names collected AI assets no use case covers and registered assets missing from the graph, with bounded lists flagged when truncated. The detail page shows the use case, its covered assets as resource links, and the lite impact assessment. Analyst+ identities get a create form (name/owner), an edit form for every API-accepted field (assets one ARN per line, data classes comma-separated, the assessment subset, with the assessment sent as null when none exists and nothing was entered), and a two-step delete; Viewer sees everything read-only. Writes go through the existing Analyst-gated API — the UI gates are display-only, as elsewhere. New route helpers (`aiUseCaseHref`) and API client functions; the AI nav section gains "Use cases". Tests cover rendering and coverage gaps, create-and-navigate, the parsed-asset save payload, delete confirmation, and role gating.

## [Unreleased] - Security hardening (batch 3)

### Security

- **Cleanups from the 2026-11-26 security review** (F-16, F-19–F-26, F-30–F-32):
  - Helmet now sends a deny-all CSP (`default-src 'none'`, `frame-ancestors 'none'`) instead of disabling the header (F-22; clears CodeQL's `js/insecure-helmet-configuration`).
  - The AI inventory `type` check uses `Object.hasOwn`, so prototype keys (`?type=constructor`) get a clean 400 (F-19).
  - The least-privilege pagination cursor is re-validated against the table key shape (and length-capped) before it can become an `ExclusiveStartKey`; a bad token answers 400, not 500 (F-20).
  - Service-token verification treats a malformed `expiresAt` as expired and any non-null revocation marker as revoked; both are pure, unit-tested helpers (F-21).
  - Attack-scenario step errors in responses are a constant; the internal driver/AWS message stays in the server log (F-16).
  - The webhook sink refuses non-https destinations (http only for localhost) and no longer follows redirects — a 3xx fails fast without retrying, so the signed payload goes exactly where the operator configured it (F-31).
  - Compliance evidence pairs use `replaceAll('|', ' ')` (F-23).
  - Dead `optionalAuthenticate` removed; `.dockerignore` excludes `terraform.tfvars` and state files (F-32).
  - Trust-center: `generatedAt` must parse as a timestamp; the build-meta object gets the same sanitizer as the fragment; both identifier tripwires gain an AWS organization-id pattern (F-24); configured URL fields are scheme-allowlisted (https/http/mailto) at load time, so a `javascript:` link fails the build instead of publishing (F-25).
  - The trust-center deploy workflow passes `TRUST_CENTER_PROJECT` through the environment instead of interpolating it into a shell command that holds deploy credentials (F-26), and the Gremlin CI job validates that an image override stays digest-pinned (F-30).

## [Unreleased] - Shadow-AI data-event depth (Phase 2)

### Changed

- **The shadow-AI coverage statement now spans both trail configurations**: management-plane calls are always recorded; model-invocation calls appear when the organization trail's data events are enabled (the text points at the new runbook); and Khalifa cannot read the trail's configuration, so the statement never claims data-plane completeness — the absence of invocation calls means "not recorded", not "none happened".

### Added

- **Runbook "Enabling Bedrock and SageMaker data events"** (`OPERATIONAL.md`, after the analyzer runbook): add advanced data-event selectors for the Bedrock/SageMaker resource types in the audit account, confirm delivery uses the path the analyzer's existing bucket and KMS grants already cover (extend if the trail delivers elsewhere), expect no Khalifa-side configuration change (the shadow-AI query already reads the data-plane sources), verify via `/ai/shadow` details and CloudTrail event history, keep data-event cost scoped, and roll back by removing the selectors — anomalies expire with the 7-day evaluation window.

## [Unreleased] - Shadow-AI surfaces (Phase 2)

### Added

- **`GET /ai/shadow`** (Viewer+): the active `SHADOW_AI_USAGE` anomalies from the graph — principal, account, source IP, the API calls seen, event count, first/last seen, and the analyzer's observed time — with an explicit `coverage` block: the plane (`management`), the evaluation window, a plain-language data-plane gap statement, the analyzer's last recorded marker (`lastAnomalyObservedAt`, `null` when it has recorded none — unknown freshness, never "clean"), and a `freshness` grade computed against the analyzer's daily cadence (fresh ≤ 2 days, stale > 4). Bounded (default 50, max 200) behind the expensive-endpoint limiter.
- **Shadow AI page** (`/ai/shadow`) beside the inventory: coverage card with the freshness note, anomaly table, and an empty state that repeats the management-plane caveat instead of implying a clean estate.
- **MCP tool `shadow_ai`** (the twelfth, still read-only): exposes the same payload, coverage statement included, to agent tools.
- Navigation picks the most specific matching route, so `/ai/shadow` highlights itself rather than the inventory beneath it.

### Changed

- README (feature table, API table) and the MCP server README document the new surface.

## [Unreleased] - Shadow-AI detection (Phase 2)

### Added

- **`SHADOW_AI_USAGE` CloudTrail anomaly (RULE-043) and the KH-AI-4 control**: the analyzer evaluates the last 7 days of Bedrock and SageMaker management-plane API calls (bedrock, bedrock-agent, bedrock-agent-runtime, sagemaker, sagemaker-runtime event sources), groups them by canonical principal — role sessions collapse to their role, so one allowlist entry covers every session — and source IP, and flags every principal outside `AI_PRINCIPAL_ALLOWLIST`; the anomaly detail carries the API calls seen. The data module and the CDK stack always seed the allowlist with the home collector roles (their own reads never flag), and an empty allowlist deliberately flags every principal. RULE-043 is a lead (auto-ticketing off; calibration reads `/rules/quality`) and KH-AI-4 judges the posture from its open findings (rule-backed control, cited from ISO 42001 A.6.2.6). Coverage is stated on every surface: model-invocation (data-plane) calls — `InvokeModel`, `InvokeAgent`, `InvokeEndpoint` — appear only when CloudTrail data events are enabled, so with them off this detection sees the management plane only and says so. Wiring: `ai_principal_allowlist` (Terraform variable → `helm_values`) and the chart's `config.aiPrincipalAllowlist` (schema-validated IAM user/role ARNs) render `AI_PRINCIPAL_ALLOWLIST` into the analyzer's configmap. Tests cover the allowlist parser, session-to-role canonicalization, the detection filter, the query shape, the pipeline path, RULE-043's graph matching, the reviewed control mapping, and the pinned rule/control counts.

## [Unreleased] - Security hardening (batch 2)

### Security

- **CORS is deny-by-default and mutations carry an Origin check** (review F-03, F-04): cross-origin headers go out only for an explicitly allowlisted origin, `Access-Control-Allow-Credentials` is gone (Bearer-only auth never needed it), `Vary: Origin` is set, and state-changing requests (POST/PUT/PATCH/DELETE) whose browser `Origin` is not allowlisted are rejected 403 — defense in depth behind the cookie-authenticated Cloudflare Access edge. Origin-less clients (scripts, MCP) are unaffected.
- **Probe endpoints are throttled and readiness is cached** (F-05): `/readyz` — a Neptune query plus a DynamoDB read — caches its result for 5 seconds, and `/readyz` and `/metrics` sit behind a pre-auth, IP-keyed limiter (`PROBE_RATE_LIMIT_PER_MINUTE`, default 600/min) so a scrape loop cannot become backend load. Serving `/metrics` on an internal-only port remains a recommended deployment follow-up.
- **Scan-heavy reads use the expensive limiter** (F-06): `/issues/stats`, `/resources/*arn`, `/ai/agents/*arn`, and `/identity/least-privilege/summary` join the 60/min expensive bucket; precomputed counters and a `resourcesInvolved` GSI remain the durable fix.
- **Cursor decoding validates its input itself** (F-07, the CodeQL `js/type-confusion-through-parameter-tampering` critical): `decodeCursor` rejects non-string tokens before Buffer semantics can apply, instead of relying on caller-side checks.
- **The CDK analyzer takes the CloudTrail bucket as a parameter** (F-08): `cloudtrailLogsBucket` (`CLOUDTRAIL_LOGS_BUCKET`) derives the Athena results location and the S3 grants; an invalid name fails synth, and an unset value keeps the legacy `cloudtrail-logs` default with an explicit synth warning.
- **Neptune ingress is restricted to the EKS nodes** (F-09): the VPC-wide 8182 rule is removed (pods use the node security group; the chart's NetworkPolicy stays the app-level control) and egress narrows to TCP 443 for AWS endpoints. Operators connecting from a bastion add their own rule.
- Documentation fix: the CDK `dspmBucketAllowlist` prop comment now matches the implemented fail-closed behavior (empty list grants no object access) — review F-27.

## [Unreleased] - Security hardening (batch 1)

### Security

- **Cognito self-service signup is disabled** in the reference module (`admin_create_user_config { allow_admin_create_user_only = true }`): the API's Viewer floor trusts verified emails, so public signup let an internet identity self-register and read the graph at Viewer level. `access_trusted_email_domain` (`accessTrustedEmailDomain`) is now surfaced through the data module and the chart (values + schema + configmap as `ACCESS_TRUSTED_EMAIL_DOMAIN`) to optionally constrain that floor to one email domain; deploy users with `admin-create-user` as the runbook already describes. From security review F-01.
- **The CDK stack no longer synthesises webhook secrets into the CloudFormation template.** Slack and webhook-signing credentials are referenced by ARN only (`SLACK_WEBHOOK_SECRET_ARN` / `WEBHOOK_SIGNING_SECRET_ARN`); create `khalifa/slack-webhook` and `khalifa/webhook-signing` out-of-band before deploying. The old deploy-time `SLACK_WEBHOOK_URL` / `WEBHOOK_SIGNING_SECRET` plumbing (whose values were emitted as plaintext `SecretString` in the template and `cdk.out`) is gone; AGENTS.md and the README describe the ARN flow. From security review F-02.

## [Unreleased] - AI BOM export

### Added

- **`GET /ai/bom`** (Viewer+): a service-level AI bill of materials — one flat `components` list of the collected AI estate (agents, knowledge bases, guardrails, models, endpoints, notebooks, domains), each component carrying `componentType` plus the inventory item's curated fields, alongside `schemaVersion`, `documentType`, `generatedAt`, per-type `totals` (null when the grouped count traversal failed, never a fake zero), and `truncatedTypes` so a capped export says so instead of looking complete. The document states its own scope in its body: read-only management-plane AWS API collection, explicitly not a code-level SBOM (no libraries, container digests, or prompt contents) and not a CycloneDX or SPDX document. Bounded per type (1000) behind the expensive-endpoint rate limiter; new OpenAPI operation and tests covering the flattened export, null totals, truncation flags, and the failure path.

## [Unreleased] - Issue lifecycle events

### Added

- **Issue lifecycle transitions flow through the sink framework**: the runner emits `issue.resolved` for every issue it resolves (including suppressed ones whose finding is gone — the payload shows the resolved status), and the API's suppression endpoint emits `issue.suppressed` after the transition is recorded. Sinks now receive an explicit `IssueEvent` instead of inferring lifecycle from delivery refs: the webhook contract carries `issue.created` / `issue.updated` / `issue.resolved` / `issue.suppressed` in `X-Khalifa-Event` and the body, with delivery refs persisted for idempotency exactly as before, and lifecycle emissions obey the same `autoTicketConfig.enabled` gate as created/updated. The Slack sink deliberately stays alert-oriented and skips lifecycle transitions; SNS publishes them with the issue's status. Suppression delivery happens after the HTTP response — a slow or failing sink never delays or fails the analyst's action, and delivery errors are logged rather than surfaced. A reopen currently reaches receivers as `issue.updated` on the next refresh that matches it (no dedicated event yet). 9 new tests: explicit and status-derived webhook events, the Slack skip, orchestrator pass-through, the runner's resolution emission, and the API paths (persisted refs, disabled/unknown rules, delivery failure).

## [Unreleased] - Service tokens

### Added

- **Scoped service tokens** (Administration, Admin+): migration step for automation that cannot hold a human Cognito session — CI pipelines, scripts, MCP clients. `POST /service-tokens` mints a `khalifa_<uuid>_<64 hex>` token against a name, a `viewer` or `analyst` role (admin cannot be minted) and a mandatory expiry (1–90 days, default 30); the plaintext is returned exactly once and only its SHA-256 hash is stored in a new `service-tokens` DynamoDB table (PITR, CMK encryption, deletion protection; API-only IAM, no collector/rule-runner access). `GET /service-tokens` lists metadata (never token material), `DELETE /service-tokens/:id` revokes immediately. The auth middleware recognises the `khalifa_` prefix before any JWT path, verifies shape/existence/revocation/expiry plus a constant-time secret comparison, maps the role through the same RBAC groups as human identities, records a throttled last-used timestamp (a lost usage stamp never fails a verified request), and answers `AUTH_UNAVAILABLE` (503) when the store cannot be reached so a store outage fails closed. Service tokens do not carry the trust-center sync's `serviceToken` flag, so the publishable endpoint stays closed to them. Wired through the Terraform data module (`serviceTokensTable` Helm value) and the chart (values + schema + configmap); 3 new OpenAPI operations with route↔spec parity, and tests for token parsing/hashing, the token store's fail-closed paths, the management routes, and the middleware branch including the 503 and RBAC floor.

## [Unreleased] - Outbound webhooks

### Added

- **Generic webhook issue sink** (`webhook` in `ISSUE_SINKS`, alongside `sns` and `slack`): issue events POST as HMAC-SHA256-signed JSON (`X-Khalifa-Signature: sha256=<hex>` over `<timestamp>.<raw body>`, so receivers can verify over the raw bytes and enforce a replay window), with `X-Khalifa-Event` (`issue.created` on the first delivery for an issue, `issue.updated` on refreshes — resolved/suppressed transitions do not flow through the sink framework yet), a unique delivery id for idempotency, and a compact payload (core issue fields, rule identity, and a UI link; paths and metadata stay behind the link). Deliveries retry with backoff on 5xx/429/network failures (bounded attempts, per-attempt timeout) and fail fast on other 4xx. Configuration: `WEBHOOK_URL` or `WEBHOOK_URL_SECRET_ARN` for the destination (credential-bearing URLs belong in Secrets Manager), `WEBHOOK_SIGNING_SECRET_ARN` (or the plaintext development fallback) for the key; a URL without a signing secret refuses to deliver. Wired through the Helm chart (values + schema, whose `issueSinks` enum now also accepts `slack` and `webhook`) and the CDK stack (signing key stored in `khalifa/webhook-signing`, read granted to the risk engine); `/integrations/status` reports its health.

## [Unreleased] - Next.js security update

### Security

- **Upgraded Next.js from 16.4.3 to 16.4.6** in `ui`, the first release outside all seven advisories of the November 2026 Next.js security release (the October 2026 critical RCE and DoS fixes landed in 16.4.1). The lockfile now also resolves `sharp` 0.35.5, the fixed version for the image-optimization advisory. `ui/next.config.js` pins `experimental.agentUpgrade` to `security`, keeping the build-time advisory check on its fail-visible policy instead of relying on the default. No application code changes.

## [Unreleased] - Bearer parsing without backtracking

### Fixed

- **The auth middleware no longer parses `Authorization: Bearer` with `^Bearer\s+(.+)$/`**, the pattern behind two pre-existing CodeQL `js/polynomial-redos` alerts on `api-service/src/middleware/auth.ts` (quadratic backtracking on long whitespace runs). A linear scan now extracts the token with identical capture semantics — case-sensitive `Bearer` prefix, at least one whitespace character, non-empty token, leading whitespace skipped, trailing characters kept verbatim — and tests pin every branch (multiple spaces, tab, empty token, wrong scheme, case) plus a 100k-space run that must finish in well under a second. Nothing else in the middleware changes.

## [Unreleased] - MCP server

### Added

- **Read-only MCP server** (`packages/mcp-server`, new workspace): eleven tools over the existing REST API — issues (list/get), resources (search/get), attack-path search, compliance summaries and control detail, AI inventory and agent detail, and the AI use-case registry plus its coverage join. stdio transport via `@modelcontextprotocol/sdk`; configuration is `KHALIFA_API_URL` plus either a Cognito Bearer token or a Cloudflare Access JWT, and `--check` validates the configuration and the API's `/livez` probe. Tools register with `readOnlyHint`, no write endpoints are exposed, argument values are never logged, and each call writes an audit line to stderr (tool, argument names, outcome, duration). Tests cover config validation, URL/header/error behavior, every tool's request shape and bounds, an SDK-level handshake over the linked in-memory transport, and an explicit no-write-surface assertion. `build:packages`, the jest projects, and the README index now include the package; nothing changes in the deployment — the server runs wherever an operator runs it.

## [Unreleased] - AI use-case registry

### Added

- **AI governance objects**: a deployment-owned use-case registry with lite impact assessments (AI AIIA-lite), stored in a new `ai-use-cases` DynamoDB table (PITR, CMK encryption, deletion protection; API-only IAM) and served by `GET/POST /ai/use-cases`, `GET/PUT/DELETE /ai/use-cases/:id` (read Viewer+, write Analyst+ with the actor from the verified token). Entries carry a slug id, owner, status, covered asset ARNs, data classes, and an assessment (status, risk tier, oversight, impacts, notes, reviewer); every field is bounded and validated, both on write and again on read. `GET /ai/use-cases/coverage` joins the registry against the collected AI estate and names unregistered assets and registered assets missing from the graph, with truncation flagged rather than hidden. First write API surface outside issue lifecycle, so the OpenAPI parity test now covers PUT/DELETE too.

## [Unreleased] - AI governance frameworks

### Added

- **ISO/IEC 42001 and NIST AI RMF as mapped frameworks**: nine curated requirements cited to canonical controls — ISO 42001 `A.6.2.4` (verification and validation), `A.6.2.6` (operation and monitoring), `A.6.2.8` (event logs), `A.9.2` (responsible use), and NIST AI RMF `GOVERN 4.3`, `MEASURE 2.4`, `MEASURE 2.7`, `MEASURE 2.10`, `MANAGE 4.1` — concentrated on the KH-AI controls plus the logging, vulnerability and detection controls they legitimately share, with the reviewed `why` recorded per requirement. They derive from the same canonical assessment pass as the other mapped frameworks (no new evaluators, no new evidence rows) and reach the trust center only while every cited control is publishable or assessed PASS/FAIL, so the AI sections stay fail-closed on installs where the AI properties are not yet collected. Mapped requirements total 52 → 61; `/compliance/frameworks` now lists eight frameworks; the trust-center sync, questionnaire, and UI framework names carry the two new sections.

## [Unreleased] - AI service-trust rule

### Added

- **AI service-principal trust collection**: the IAM stage now parses each role's trust policy for the AI service principals that run workloads on the account's behalf (`bedrock.amazonaws.com`, `sagemaker.amazonaws.com`, `bedrock-agentcore.amazonaws.com`) and writes `trusts_ai_service` plus the `trusted_ai_services` list on every role every run — the flag cannot go stale, and the list is explicitly cleared when a trust disappears. This is what the deferred RULE-042 slice needed: the collector previously parsed only cross-account account ids from trust policies, so the rule would have read an empty graph.
- **`RULE-042` — AI Service Can Assume a Wildcard-Privileged Role** (high, catalogue 41 → 42, auto-ticketing off): a role an AI service principal can assume holding an Allow on `Resource: *`. Mapped to `KH-IAM-1` (externally trusted and broadly privileged), whose rule-backed assessment now reads this rule too. ATT&CK `T1199`/`T1078.004` (mirrors RULE-006), remediation hint, decisive facts, Gremlin Server fixtures with scoped/denied/untrusted negatives, and trust-parsing unit tests (string and list principals, encoded documents, single-statement objects, deny statements, non-AI services).

## [Unreleased] - AI privilege rules

### Added

- **Two AI privilege rules** (catalogue 39 → 41, auto-ticketing off until firing rates are observed): `RULE-037` Bedrock agents and AgentCore runtimes whose execution role the policy evaluator found administrative; `RULE-041` agent action-group Lambda functions whose role is administrative (escalation paths on tool roles stay RULE-034's territory). Asked-for `RULE-042` (roles trusted by AI service principals) is deliberately deferred: the collector parses only cross-account account ids from role trust policies, so the rule would read an empty graph today; service-principal trust collection lands in its own slice first.
- **`KH-AI-1` scope extended** to the Lambda tools behind agent action groups: its description, evidence requirements, and evaluator now measure both an AI workload's own execution role and a reachable tool's role, so the new rules' findings are violations the control actually assesses. Reviewed mappings: `RULE-037` → `KH-AI-1`, `RULE-041` → `KH-AI-1`.

## [Unreleased] - AI config-gap rules

### Added

- **Three AI risk rules** (catalogue 36 → 39, all auto-ticketing off until their firing rates are observed): `RULE-038` Bedrock agents collected without a guardrail (`guardrail_configured = false`; AgentCore runtimes are out of scope); `RULE-039` Bedrock knowledge bases whose S3 data source bucket is publicly accessible; `RULE-040` SageMaker notebooks with direct internet access running an administrative role, the same shape as RULE-004 for a new workload. Curated ATT&CK mappings (`RULE-038` T1190/T1078.004, `RULE-039` T1530, `RULE-040` T1190/T1552.005), remediation hints, decisive-fact entries, and Gremlin Server fixture tests for every rule.
- **Reviewed control mappings**: `RULE-038` → `KH-AI-2`, `RULE-039` → `KH-AI-3`, `RULE-040` → `KH-AI-1` and `KH-IAM-1` (an admin role on an internet-reachable AI workload is a narrower slice of both), with the controls' `relatedRules` and evidence requirements updated to match.

## [Unreleased] - KH-AI controls

### Added

- **Three Khalifa-baseline AI controls** (`KH-AI-1`..`KH-AI-3`), evaluated per account/region against collection coverage: AI workloads (Bedrock agents, AgentCore runtimes, SageMaker endpoints, notebooks, Studio domains) whose execution role the policy evaluator marked administrative; Bedrock agents without a guardrail; and knowledge bases grounding on publicly accessible S3 buckets. Each is NOT_EVALUATED until the property it reads has been collected (role `is_admin`, agent `platform`, knowledge-base `data_source_count`), so a fresh deployment does not show vacuous passes. They are the reviewed-mapping homes for the AI rules that follow; mapped-framework citations (ISO 42001 / NIST AI RMF) remain a later slice. Baseline grows 42 → 45 controls (92 total).

## [Unreleased] - AI inventory UI

### Added

- **AI inventory pages**: `/ai` renders every collected AI asset type — agents, SageMaker endpoints and notebooks, Studio domains, knowledge bases, custom models, and guardrails — with per-type counts, truncation notes, account names, and curated facts; agents open an `/ai/detail` page with their execution role, knowledge bases, tools, guardrail, custom model, open issues, and links to attack paths and the resource explorer. Attack-path rendering knows the AI vertex labels and edges, and graph flags cite direct internet access on notebooks and unguarded agents from collected facts only.

## [Unreleased] - AI inventory API

### Added

- **AI inventory API**: `GET /ai/inventory` serves bounded per-type sections (agents, knowledge bases, guardrails, custom models, endpoints, notebooks, Studio domains) with counts (null when the grouped count query fails, never a failed page), curated facts, and truncation flags; `?type=` and `?limit=` narrow the read, and the endpoint carries the expensive-read rate limit. `GET /ai/agents/{arn}` serves one agent with its execution role, knowledge bases, guardrail, action-group tools, custom model, and open issues, grouping neighbors by edge label in both edge orientations. Both require Viewer and are documented in the OpenAPI description (which the route/spec parity test pins).

## [Unreleased] - Test heap headroom

### Changed

- **CI test heap raised to 12 GB** (8 → 12): the single-process `--runInBand` jest run with coverage accumulates past the old ceiling on the fuller AI-inventory test tree — a recent PR run died with an 8 GB heap OOM mid-suite. Coverage floors, the single-process design, and the test set are unchanged; only the V8 old-space limit moved, and `ci:test` and the workflow env stay in step.

## [Unreleased] - SageMaker AI inventory

### Added

- **SageMaker AI inventory collection**: a `sagemaker` stage collects endpoints (with their endpoint configuration's execution role, KMS key, VPC and network-isolation facts, and data capture state), notebook instances (direct internet access, root access, volume KMS, instance metadata service version), and Studio domains (auth mode, app network access type, KMS, VPC, execution role). New graph vertices `AiEndpoint`, `AiNotebook`, `AiDomain`, each linked to its execution role with `RUNS_AS`. The read-only `AiRead` statement gains seven `sagemaker` actions on the member role template and the hub grants. Studio apps, models, training jobs, and pipelines are not collected yet.

## [Unreleased] - AI inventory collection

### Added

- **AI/agent inventory collection**: a `bedrock` stage collects Bedrock agents, knowledge bases (with their S3 data sources), guardrails, and custom models; an `agentcore` stage collects AgentCore agent runtimes with their execution roles. New graph vertices `AiAgent` (Bedrock agents and AgentCore runtimes, split by `platform`), `AiKnowledgeBase`, `AiGuardrail`, `AiModel`, and edges `RUNS_AS`, `HAS_KB`, `HAS_ACTION_GROUP`, `PROTECTED_BY`, `READS_FROM`, `HAS_ROLE`, `USES_MODEL`. Prompt and instruction bodies are never stored (`has_instruction` presence flag only), and every read is read-only: the member role template and the hub grants gain the `AiRead` statement. Bedrock Flows, inference profiles, and AgentCore gateways/memories are not collected yet; rules, API, and UI for the new inventory follow in later PRs.

## [Unreleased] - Tailwind 4

### Changed

- **UI moves to Tailwind CSS v4** (3.4.19 → 4.3.5): PostCSS now runs `@tailwindcss/postcss` (the plugin left the package), `globals.css` imports `tailwindcss`, and the v3 JS config is gone (v4 detects sources). The v4 utility renames are applied deliberately — `shadow-sm`/`rounded-sm` → `-xs`, bare `shadow`/`rounded`/`blur` → the new `-sm`, `outline-none` → `outline-hidden`, bare `ring` → `ring-3` — so nothing silently takes the v4 meaning. The design-token contrast test now parses v4’s `oklch()` palette values (it read the v3 hex palette directly).

## [Unreleased] - Coverage thresholds

### Added

- **Coverage floors in CI**: `ci:test` now runs jest with `--coverage` and global thresholds (statements 78 / branches 70 / functions 74 / lines 79), set ~1 point under the measured baseline (79.5 / 71.2 / 75.0 / 80.6 across 163 suites) and run under the same 8 GB heap the CI job already uses.

## [Unreleased] - UI shell smoke

### Changed

- The container smoke test now asserts the UI serves its application shell (the `Khalifa - Security Graph` title on the redirected root), not just `/healthz` — pages needing the API render their empty/error states without one, so the shell is the meaningful boundary.

## [Unreleased] - Dev container and template docs

### Added

- **Dev container** (`.devcontainer/`): the Node 24 image plus Docker-in-Docker, Terraform, and kubectl/Helm features, with `npm ci` on create — Dependabot gains a `devcontainers` entry to keep the feature refs current. `templates/README.md` documents the member-account CloudFormation pair (parameters, ExternalId handling, and the deploy script).

## [Unreleased] - Architecture diagrams

### Added

- **Two Mermaid diagrams in ARCHITECTURE.md**: the graph model's main node classes and the stored edge types rules traverse (the schema tables remain exhaustive), and the reconciliation-to-publish flow with its record states and per-requirement gates.

## [Unreleased] - Supply-chain workflows

### Added

- **CodeQL** code scanning (javascript-typescript, `security-extended`, on PRs/main plus a weekly sweep) and the **OpenSSF Scorecard** (weekly, results published to the OpenSSF API and code scanning). All actions are SHA-pinned, and a new Dependabot group keeps the three `github/codeql-action` usages on the same version.

### Deferred

- **Dependency review** (`actions/dependency-review-action` on PRs) needs the repository's dependency graph, which is currently disabled — the action fails `Forbidden` against a repo without it. PRs are already screened by the baseline-aware `npm run ci:audit` in the quality job; enable Settings → Code security → Dependency graph and add the workflow when wanted.

## [Unreleased] - Domain metrics and posture alerts

### Added

- **Domain gauges on `/metrics`**: `khalifa_open_issues{severity}` and the reconciliation trio (`khalifa_reconciliation_ok` / `_status` / `_age_seconds`) plus `khalifa_domain_metrics_ok`, read from the issue repository and the reconciliation record on a five-minute interval and cached — stale is preferable to a gap, and the scrape stays cheap.
- **Posture alerts** in the chart's PrometheusRule: reconciliation not OK (15m, critical — the trust center publishes nothing while it holds), reconciliation older than 36h (1h), and a failing domain refresh (30m). Two dashboard panels (open issues by severity, reconciliation state) join the API dashboard.

## [Unreleased] - Build identity and AWS alarms

### Added

- **Runtime build identity**: the release build bakes `BUILD_VERSION`/`BUILD_SHA` into the image; the API reports them at `/version` (unauthenticated, documented in the OpenAPI spec) and as `khalifa_build_info{version,sha}` on `/metrics`, and the release workflow passes both build args.
- **CDK alarms**: DLQ-not-empty, incremental-queue-stalled (>15m), and queue-processor-errors publish to a `security-graph-alarms` SNS topic — the AWS-native counterpart to the chart's PrometheusRule; opt-in email via the stack's `alarmEmail` property.

## [Unreleased] - OpenAPI reference

### Added

- **OpenAPI 3.1 description of the API**, served unauthenticated at `/openapi.json`: 50 operations with auth role floors, parameters, and the error shape. `openapi.test.ts` pins it to the Express route table in both directions (no undocumented route, no phantom operation) and keeps exactly the probes/metrics/description routes public — drift fails CI.

## [Unreleased] - Release image signing

### Added

- **Keyless cosign signing**: the release workflow signs every published image digest with Sigstore using the workflow's OIDC identity (`id-token: write` was already granted), alongside the existing provenance and SBOM attestations. OPERATIONAL.md §G gains a `cosign verify` snippet (identity regexp + digest) and a pre-production checklist item for it.

## [Unreleased] - Backup and restore runbook

### Added

- **Backup & restore runbook** (OPERATIONAL.md §K): coverage table (Neptune snapshots 7d, DynamoDB PITR 35d on all eight tables, Secrets Manager 30d recovery window), restore procedures for DynamoDB / Neptune / secrets, and a quarterly drill — with the honest gaps recorded (Cognito users are not backed up; S3 query results are regenerable). The AGENTS.md runbook index now points at it.

## [Unreleased] - Monitoring & alerting

### Added

- **Prometheus alert rules** (chart, opt-in via `prometheusRule.enabled`): API metrics absent (15m), 5xx ratio above 5% (10m), and average latency above 1s (10m) — the thresholds the SLO table already names. Additional PrometheusRule groups append through `prometheusRule.rules`.
- **Grafana dashboard** (`deploy/observability/grafana-dashboard.json`): requests by status, 5xx ratio, average latency, and top routes; import and pick the Prometheus data source.

### Notes

- Domain alerts (issue backlog, reconciliation staleness, queue depth) need domain gauges that the API does not expose yet; deferred deliberately rather than alerted on absent data (recorded in `deploy/observability/README.md`).

## [Unreleased] - Repo completeness

### Added

- **Community files**: `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), issue forms for bugs and feature requests with security-routing contact links, and a pull-request template matching the house style (Summary / Why this is safe / Test plan).
- **Onboarding aids**: `api-service/.env.example` (every variable the service reads, with the in-code defaults), `ui/README.md`, and a Helm chart `README.md` plus `templates/NOTES.txt` post-install hints.
- **`.editorconfig`** aligned with the Prettier settings (2-space, LF, final newline; Markdown exempt from trailing-whitespace trimming).

### Fixed

- README API table no longer carries a duplicated header row (it rendered two stray rows).
- OPERATIONAL.md monitoring URLs folded into the Logging & Observability section — the standalone copy had collided with the "I." letter used by Graph Query Profiling.

### Changed

- Untracked accidental artifacts: `cdk/node_modules/**` (8,110 files) and `ui/tsconfig.tsbuildinfo` — both stay ignored and on disk, but `npm ci` and typecheck no longer dirty the working tree.

## [Unreleased] - Express 5

### Changed

- **API runtime moves to Express 5** (4.22.2 → 5.3.0, with `@types/express` 5): the slash-containing ARN detail routes (`/secrets/*arn`, `/resources/*arn`, and the `/identity/` principal routes) use the v5 named-wildcard syntax — the old `:arn(*)` form now throws at registration on path-to-regexp v8 — the ARN middleware and handlers rejoin the captured path segments, and route params follow the v5 `string | string[]` types. The default query parser is now Express's built-in `simple`; the flat query parameters this API uses are unaffected.

## [Unreleased] - Dependency update automation

### Added

- **Dependabot version updates**: `.github/dependabot.yml` covers the npm workspace root with one entry (the root `package-lock.json` is the only lockfile CI and the container build consume, so it resolves `api-service`, `cdk`, `packages/*`, `ui` and `lambdas/*`), both Dockerfiles (the digest-pinned Chainguard node stages; the Gremlin server takes digest updates but keeps its Neptune-pinned 3.7.1 tag), the four Terraform modules (provider constraints live in `versions.tf`; `.terraform.lock.hcl` stays gitignored) and the SHA-pinned GitHub Actions — weekly, Mondays 09:00 UTC. The AWS SDK/`@smithy` and typescript-eslint groups keep lockstep packages in one PR, and two known-blocked ranges are ignored with their reasons recorded: `typescript` 7.x (ts-jest's `>=4.3 <7` peer range) and Gremlin `>= 3.8.0` (Neptune engine 1.4.7.0 speaks 3.7.1 only).

### Notes

- The `dependencies` and `github-actions` labels were created on the repository so Dependabot can apply them to its PRs.
- `eslint` majors (`>= 9`) are ignored until the flat-config migration lands: ESLint 9+ defaults to `eslint.config.js` and drops `--ext`, while the repo still lints through `.eslintrc.js` on 8.57.1.

## [Unreleased] - Risk windows, exposure series and trust-center projections (long tail, part 2)

### Added

- **Per-issue risk windows**: a new engine module (`slo.ts`) sets an SLA window per severity (critical 7 days, high 30, medium 90, low 180) and derives, deterministically from `createdAt`, the age, burn (`age / window`), state (`ok` / `burning` at 80% / `breached` past the window) and days-to-breach. Open issues expose it on read (`GET /issues`, `GET /issues/:id` — no stored state), the Issues list marks burning and breached findings, and the issue page's Status card states the window.
- **Two new trend series**: `sloBurning` (open findings past 80% of their window, split by severity plus the breached count — derived from the open issues the snapshot already reads, no extra query) and `exposedByType` (internet-exposed vertices grouped by resource type — one bounded, label-only read capped at 2000 with an explicit truncation flag; the cost objection answered by bound, not by skipping the series). Both flow through the trends route with sanitized samples and appear on the Trends page.
- **Trust-center projections**: while the reconciliation record is `OK`, `GET /compliance/reconciliation/publishable` attaches compact series projections (metric id, per-day slope, confidence, basis/horizon days, 30-day value) for open findings, backlog risk score and SLO burn, sharing one forecaster with the trends route (extracted to `services/trend-forecast.ts`). The sync layer maps the fixed metric ids to **reviewed labels** (nothing else can reach the page), drops unknown metrics and out-of-range values, and the sanitization tripwires scan the whole fragment; the rendered page gains a "Where the posture is heading" block. STALE/MISSING publishes nothing and unreadable trends omit projections without failing the response.

### Notes

- This completes the predictive completion plan (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`); the one deliberate remainder is ASN attribution, deferred with its reason recorded (external dataset + licensing).

## [Unreleased] - UEBA breadth and EPSS/KEV enrichment (long tail, part 1)

### Added

- **Behavioural anomalies in the CloudTrail analyzer**: two new bounded queries (7-day window against a 30-day baseline, same partition projection and exclusions as the existing three) — `NEW_API_FOR_PRINCIPAL` (API calls a principal never made in the baseline; a service it never touched shows through its calls) and `UNUSUAL_HOUR_ACTIVITY` (UTC hours the principal never used). Rows carry a `detail` column (the new APIs, or the hours; capped at 200 chars), the anomaly nodes record it, and two new medium/low rules (RULE-035/RULE-036) surface them — neither auto-tickets (behavioural leads need `/rules/quality` evidence first). ASN attribution is deliberately deferred: it needs an external IP→ASN dataset and a licensing decision, recorded in the plan.
- **CVE and EPSS threat-intel types**: `threat-intel-import` now imports known-exploited CVE lists (`THREAT_INTEL_CVE_LIST_S3_URI`, e.g. a CISA KEV export) and EPSS score lists (`THREAT_INTEL_EPSS_LIST_S3_URI`, `CVE-YYYY-NNNN,score` — the FIRST CSV's first two columns). The runner candidates `Vulnerability` vertices' `cve_id` for both; a KEV match marks the exploit available and an EPSS score rides the exploitability factor — now one shared helper, `max(CVSS/10, EPSS)` +0.2 for a known exploit, used by both the likelihood and the score so they cannot disagree.

### Load-bearing updates (explicit)

- Rule catalogue **34 → 36 rules** (both enabled, auto-ticketing off): pinned counts in `rules.test.ts`, README and the ARCHITECTURE diagram updated.
- `REVIEWED_MAPPING` (`control-rule-mapping.test.ts`) gains reviewed entries for RULE-035/RULE-036 (both → KH-DET-1, with reasons); `RULE_TECHNIQUES` gains T1078 for each; `getRemediationHint` gains both hints.
- KH-DET-1 (`compliance-types.ts`) broadened from "credential-use anomalies" to "identity anomalies": `relatedRules` now includes RULE-035/RULE-036 and the evidence text names the new types (control counts unchanged).
- Terraform (variables/outputs), chart values/schema/configmap and the OPERATIONAL threat-intel runbook carry the two new list URIs.

### Notes

- Still open from the re-review (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`): long-tail part 2 — trust-center publication of projections, per-issue risk window and SLO-burn thresholds, exposure-by-type series.

## [Unreleased] - Observed-traffic hop citations and shift-left v2

### Added

- **Endpoint-level flow-log evidence**: the flow-log analyzer now runs a second, bounded aggregation alongside the per-interface totals — the top remote senders (`srcaddr`) per interface, ranked by bytes with a window function, capped at 5 per interface with a parsed-row cap and two Athena scans per run. The endpoints ride the existing `TrafficObservations` row (TTL unchanged); a failure in the endpoint query degrades to observations without citations, never a failed run. The collector deduplicates the top senders across an instance's interfaces (biggest first, capped at 5) onto `observed_endpoints`.
- **Hops cite observations**: attack paths carry per-hop `observedTraffic` citations (the engine maps each observed vertex to the 1-based hop that arrives at it, tolerantly), the explorer response and issue metadata include them, and the graph draws an "observed traffic from <address>" chip on the hop's target — so a path shows observed traffic on a specific hop, not just configured exposure.
- **Shift-left v2 in `risk:plan`**: IAM policy documents embedded in the plan (`aws_iam_policy` / `aws_iam_role_policy`) are parsed with the same parser the CIEM evaluator runs; a policy that newly grants `iam:PassRole` on `Resource: "*"` fails the gate as critical, and a wildcard `Action: "*"` is high. With a before-policy (plan `change.before`, or `--policy-before` with the new `--policy`) checks are a true diff — unchanged grants are not re-reported; conditions/SCPs are explicitly not evaluated. New `--helm-values values.yaml` flags an internet-facing ingress as high (plain enabled ingress: a medium note). Standalone policy files cover non-Terraform flows; the README documents the optional CI gate for all three inputs.

### Notes

- Still open from the re-review (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`): the long tail (UEBA breadth, EPSS/KEV enrichment, trust-center publication of projections, per-issue risk window/SLO).

## [Unreleased] - Freshness tempering across risk

### Changed

- **Likelihood is now five factors**: exposure, privilege, exploitability, reachability and **coverage** — the freshness of the graph the path was read from. The level and thresholds move to `packages/risk-engine/src/coverage.ts` as the single source of truth (the API's coverage statements grade with the same function), and the level scales the product deterministically: `aging` × 0.8, `stale` × 0.5. `unknown` (nothing collected yet, or a failed read) is deliberately not discounted — surfaces label it in words — so a fresh install is not punished while a provably old graph can never look confident.
- **The rule runner resolves coverage once per run** (newest SUCCEEDED `resource-inventory` `CollectionCoverage` completion, bounded at 5000 and failure-tolerant) and passes it to every path likelihood; each issue created or refreshed carries `metadata.coverageLevel`. The attack-path explorer and fix simulation temper their likelihoods the same way, and the explorer response now includes the coverage statement beside `truncated`.
- **The UI states coverage where results appear**: the explorer shows the statement note under its results, the fix panel under the edge ranking, the scenario card after a run, and the issue page labels the graph coverage the issue was scored against ("— the path likelihood is tempered down" for aging/stale).

### Notes

- Still open from the re-review (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`): observed-reachability v2 (remote endpoints, per-hop citation), shift-left v2 (IAM diff/Helm, CI wiring), and the long tail (UEBA breadth, EPSS/KEV, trust-center projections, per-issue risk window/SLO).

## [Unreleased] - Event-triggered recompute

### Added

- **Event-triggered policy evaluation**: the incremental collector now signals when a batch could have moved an escalation — any IAM node (`IamRole`, `IamUser`, `IamGroup`, `IamPolicy*`, `AccessKey`) or IAM edge (`TRUSTS`, `HAS_IAM_ROLE`, `ATTACHED_TO`, `MEMBER_OF`, `HAS_ACCESS_KEY`) marks the batch recompute-worthy — sending one best-effort message to a new `recompute` FIFO queue (`RECOMPUTE_QUEUE_URL`); a missing queue or a send failure never fails collection. The `recompute-worker` runtime command runs as a Deployment (rendered only when the queue is wired; policy-evaluator IRSA role plus receive/delete on the queue) that long-polls it and re-runs **the policy evaluator**, so escalation paths refresh within one incremental cycle instead of at the evaluator's scheduled hour; the hourly rule run still raises the corresponding issues. Two bounds keep the heavy job in check: the producer's FIFO deduplication id collapses a five-minute burst to one message, and the worker refuses to evaluate more often than `RECOMPUTE_MIN_INTERVAL_SECONDS` (default 900, chart `recomputeWorker.minIntervalSeconds`), deleting covered messages. A failed evaluation leaves messages for SQS redelivery and the queue's DLQ; the scheduled evaluator remains the backstop. Terraform creates the queue + DLQ, grants the incremental collector `SendMessage` and the policy-evaluator role receive/delete, and flows `recomputeQueueUrl` into the chart. The CDK path is not wired (documented).

### Notes

- Still open from the re-review (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`): freshness tempering inside scores (G9), observed-reachability v2 (remote endpoints, per-hop citation), shift-left v2 (IAM diff/Helm, CI wiring), and the long tail (UEBA breadth, EPSS/KEV, trust-center projections, per-issue risk window/SLO).

## [Unreleased] - Outcome labels and coverage statements

### Added

- **Independent-detector corroboration**: once per run the rule runner resolves the resources Security Hub / GuardDuty findings point at (`DETECTS_ON`, one bounded read capped at 5000, truncation-aware and failure-tolerant) and records `metadata.independentFinding` on created and refreshed issues — true when one of the issue's resources was flagged too, false when the complete set missed it, absent when the set was unreadable, truncated, or the rule is those detectors themselves (RULE-018/029, where corroboration would be circular). A refresh clears the label when it can no longer be determined.
- **Real corroboration metric**: `GET /rules/quality` reads the label through the same bounded `StatusIndex` projections and publishes `corroborated`, `labeled`, and `corroborationRate = corroborated ÷ labeled` (null below five labelled issues) beside the dismissal rate; the Rules page gains a "Corroborated" column and explains that it does not change the verdict, which stays dismissal-based until the published data and a calibration decision support moving it. Auto-ticketing remains off per the P6 policy.
- **Coverage statements**: a shared helper grades the newest SUCCEEDED `resource-inventory` collection (`fresh` ≤ 8h, `aging` ≤ 72h, `stale` beyond, `unknown` when unreadable, failure-tolerant) and `/attack-paths/simulate` and `/attack-scenarios/:id` now return it with their counts; the issue fix panel and scenario results show it, and `risk:plan` states `plan-time` coverage with the same caveat its findings carry. The predictive surfaces no longer report counts without saying how fresh the graph they read is.

### Notes

- Still open from the re-review (`~/Documents/Testing/plans/2026-10-27-predictive-completion.md`): event-triggered recompute (G10), freshness tempering inside scores (G9), observed-reachability v2 (remote endpoints, per-hop citation), shift-left v2 (IAM diff/Helm, CI wiring), and the long tail (UEBA breadth, EPSS/KEV, trust-center projections, per-issue risk window/SLO).

## [Unreleased] - ATT&CK mapping and adversary scenarios (P7b-2)

### Added

- **Curated MITRE ATT&CK mapping for the rule catalogue**: `attack-techniques.ts` (risk-engine) pins a reviewed technique set (ids, names, tactics) to every rule — the framework-citations pattern, with a test that every rule is mapped, every technique is known, and ids are well-formed, so drift fails CI. Techniques ride on `GET /rules`/`/rules/:id`, on each issue's metadata (`attackTechniques`), and as an "ATT&CK techniques" card on the issue page.
- **Graph-only adversary scenarios**: three curated chains of existing rules (`leaked-credential-to-data`, `internet-to-admin`, `cicd-to-cloud-takeover`) whose steps name the rule that would be that step's evidence. `GET /attack-scenarios` lists them with resolved technique objects and rule names; `GET /attack-scenarios/:id` (Viewer + expensive-query limiter) re-runs each step's rule query against the live graph — deduped, capped at 200 paths per step with `truncated` flagged — and reports the matched path count and first resources per step, the matched-step total, and per-step errors while the remaining steps still run (only an all-steps failure is a 500). Nothing is executed and no AWS call is made; the "Adversary scenarios" page under Inventory runs one on demand and says so.

### Notes

- P7b is now complete. Executing scenarios against real AWS (red-team tooling) is explicitly out of scope for this repository — it is read-only detection, and live execution would need sandbox accounts and blast-radius approvals; scenario results are attribution over collected evidence, labelled as such.

## [Unreleased] - Threat-intelligence matching (P7b-1)

### Added

- **Customer threat-intel matching**: `threat-intel-import` (runtime command; CronJob **suspended by default**, running as the rule-runner service account) imports plain S3 lists — one indicator per line, `#` comments, IPs (v4/v6) and 12-digit account ids — into a `ThreatIndicators` table with a TTL (`threat_intel_ttl_days`, default 90): freshness is the TTL, so a dropped indicator expires by itself, and invalid lines are skipped and counted in the log. Nothing calls the internet — the lists live in an account-owned bucket, and AWS's own managed reputation lists need no import because GuardDuty applies them (the findings they drive already feed RULE-018/RULE-029). Terraform creates the table, grants the rule-runner role read/write on it, and `s3:GetObject` on `threat_intel_list_bucket` when set; the list URIs, table name, and TTL flow through the chart config.
- **Matches change ranking**: the rule runner joins the store against the facts rules already match — an anomaly's `source_ip` and a trusted `ExternalAccount`'s account id — and a match adds a flat **+10 `threatIntelContribution`** to the risk score (additive like exploitability; a fact about the path, not a proportional strength). The issue records `threatIntelMatches` (type, value, source) and the issue page renders a "Threat intelligence" card; a refresh clears matches whose indicator is gone. **No auto-ticketing** for matched issues until `/rules/quality` shows the measured precision P6 requires, and the offline `risk:plan` gate is unaffected (no store to read, so it never claims a match). The lookup is failure-tolerant: a missing table or grant scores without it and logs a warning.

### Notes

- P7b-2 (TTP mapping to MITRE ATT&CK and graph-only adversary-emulation scenarios) remains open — it depends on the curated mapping table this phase deliberately left out; and the importer does not fetch external feeds (commercial/open IoC subscriptions would add the deployment's first outbound-internet component and licensing constraints on storing indicators).

## [Unreleased] - Observed reachability (P7a)

### Added

- **Observed reachability from VPC flow logs (optional, cost-gated)**: a new `flow-log-analyzer` runtime command aggregates ACCEPT flows per network interface — Athena over a `vpc_flow_logs` Glue table with partition projection (account/region/day) and the standard v5 fields, the account id taken from the partition — into a `TrafficObservations` DynamoDB table (one row per interface, TTL 30 days; window `flowLogAnalyzer.days`, default 7, max 31; at most 5000 interfaces per run, truncation logged). Terraform creates the table and the Glue table only when `flow_logs_bucket` is set (alongside the CloudTrail database it reuses), and the CronJob ships **suspended** by default: nothing runs or costs anything until an operator opts in. The collector reads the table during EC2 collection with the hub's own credentials (member-account credentials never touch it) and marks instances `traffic_observed` plus the latest observation time — the read is tolerant, so an absent table, a missing grant, or an analyzer that never ran simply means no observed traffic.
- **Observation in prediction and evidence**: path likelihood reachability is now observed AND configured — traffic observed on a workload proves reachability even when a restricted read (`lambda_exposure_restricted`, `collection_restricted`) left the configuration unknown, where it previously halved the factor. The issue page lists the latest observation as an "Observed traffic" fact beside the configured ones.
- **IAM**: the cloudtrail-analyzer role gains, only when flow logs are enabled, `TrafficObservations` writes, the flow-logs Glue table, and the bucket (plus optional KMS decrypt); the hub collector roles gain `dynamodb:BatchGetItem`/`GetItem` on the observations table. Helm values gain `flowLogAnalyzer` (with the standard NetworkPolicy egress component), `config.trafficObservationsTable`, and a `days` field on cron-job values.

### Notes

- Deferred: threat-intel enrichment (IOC feeds, TTP mapping) and adversary-emulation scenarios — both need a provider/format decision; source-ASN and time-of-day baselines from P4's note; and the CDK path does not create `TrafficObservations`, which the collector's tolerant read already handles.

## [Unreleased] - Rule quality and calibration (P6)

### Added

- **Per-rule quality report**: `GET /rules/quality` (Viewer) joins every rule's open/suppressed/resolved issue counts — read through the same bounded `StatusIndex` projections the issue summary uses — with the catalogue (name, team, severity, enabled, auto-ticket), and publishes `dismissalRate = suppressed ÷ handled` with a verdict: `reliable` under 20% over at least 10 closed issues, `noisy` at 50% or more, `mixed` between, `insufficient-data` before that. The rule runner and report keep no new state: suppression remains the recorded human judgement (reason, actor, expiry in the status history), and the report says plainly that the rate is a noise proxy, not precision. A `/rules` page under Risks renders the table with the thresholds explained, sorted noisy-first.
- **Calibration policy**: severity, scoring-weight, and auto-ticket changes cite the quality report as evidence; `RULE_QUALITY_*` thresholds are explicit constants so a change is an edit with recorded evidence, not a judgement call (also noted in AGENTS.md §2.3).

### Notes

- True precision/recall waits on outcome labels (GuardDuty/Security Hub findings and incident links joined to issues), and the first live calibration change (for example enabling auto-ticketing on a rule whose measured rate supports it) waits for production data — the report and thresholds are the mechanism that makes that change evidence-based rather than guessed.

## [Unreleased] - Shift-left plan analysis (P5)

### Added

- **Pre-deploy Terraform plan analysis**: `npm run risk:plan -- plan.json` (a `terraform show -json` document; `scripts/risk-plan`) predicts which catalogue rules a plan's creations and updates would feed and prints each finding's detail and the path shape the live graph would draw: RULE-002 for world-open ingress covering SSH/RDP (inline, `aws_security_group_rule`, and `aws_vpc_security_group_ingress_rule` shapes; other ports are flagged without inventing a rule id), RULE-006 for account-root and `Principal: *` trusts, RULE-007 for public bucket ACLs / disabled public-access blocks / anyone bucket policies, RULE-008 for `publicly_accessible` RDS, RULE-019 for world-open EKS endpoints, RULE-009 for `authorization_type = "NONE"` function URLs, RULE-010 for anyone or foreign-root secret policies, and RULE-024 for instances without enforced IMDSv2. It exits 1 when any finding reaches `--min-severity` (default high), supports `--json`, and reuses the catalogue by a local copy that a drift test pins to the engine's names and severities. CI-gate wiring is documented in `scripts/risk-plan/README.md`; no workflow is added by default.

### Notes

- Plan-time analysis is attribution, not simulation: a plan knows less than collection (data classification, which accounts are collected, the real topology), and findings say what collection would add. Deviation × blast-radius scoring and probe plans against the live graph remain with the later phases.

## [Unreleased] - Behavioral baselines (P4)

### Changed

- **AccessDenied spikes are deviations from each principal's own baseline, not a fixed count**: the analyzer now pulls per-principal-per-IP-per-_day_ counts for the evaluation window plus a 30-day baseline and decides in code (testable against historical windows): a day flags when it reaches mean + 3 standard deviations of that pair's daily counts, with 10% of the mean as a floor on the spread (a perfectly steady principal is not flagged by +1) and an absolute floor of 10 events. A steady 25-denieds-per-day principal is no longer flagged at 26 (the old fixed threshold's false-positive class), and a quiet principal jumping to 12 — which the old threshold of 20 missed — is flagged. When fewer than 7 baseline days exist the previous fixed threshold applies (cold start). Each spike records `baseline_mean`, `baseline_stddev`, `baseline_days`, `basis` and `deviation`, and the principal's blast radius ranks it in scoring as before.
- **Secret-read "new source IP" is a true IP baseline**: the query joins the evaluation window's secret reads against the DISTINCT source IPs the principal used in the 30 days before it, left-joined, instead of the principal-first-seen proxy — an IP dormant for the whole baseline window and used again now counts as new, and the principal-age requirement is gone.

### Notes

- Deferred: source-ASN, time-of-day and first-seen-service baselines; an explicit deviation × blast-radius score term (the principal's blast radius already ranks deviating findings through the existing scoring factors); and provisioning a dedicated false-positive dashboard over live history.

## [Unreleased] - Trajectory forecasting (P3)

### Added

- **Three more trend series**: `openRiskScore` (the sum of every open finding's risk score, so a few criticals weigh more than many lows), `mttrHours` (mean hours from opening to resolution over issues resolved in the last 30 days, from one bounded page of the resolved status), and `adminPrincipals` (IAM users and roles the policy evaluator found to be admin — a leading indicator of blast-radius growth). The optional sources fail soft: an unreadable issue store or graph skips the day's point instead of failing the snapshot.
- **Explainable projections**: `forecastSeries()` (risk-engine) fits an ordinary least-squares line over the window and returns 7/30-day projections with a residual band and a confidence level (`high` = ≥14 points, tight residuals; `medium` = ≥7 points, moderate; otherwise `low`). `GET /trends/:metric` now returns `forecast` for every series with at least five points, and degrades the confidence a level — with the reason in `note` — when no runner pass recorded in two days or the window has three or more missing days (the trend-store equivalent of the compliance engine's `freshCoverage` gate).
- **Trends page projections**: the summary card renders the 7- and 30-day projections with their ranges, a confidence badge, the recent slope, and any staleness note; the metric picker gains copy for the three new series.

### Notes

- Deferred: trust-center publication of projections (needs the publishable discipline to cover them), a per-issue risk window from resolution history, SLO-burn thresholds, and an exposure-by-type series (a graph-wide group-by scan was judged too heavy for the hourly runner).

## [Unreleased] - Path likelihood and fix simulation (P2)

### Added

- **Path likelihood**: `pathLikelihood()` (risk-engine) returns an explainable 0..1 value — the product of exposure (internet 1 / cross-account 0.7 / internal 0.3), privilege (admin 1 … service-linked 0.4), exploitability (CVSS/10, +0.2 with a known exploit, capped at 1) and reachability (halved when a path vertex marks its exposure or state as unreadable). Unknown detail is a mid-value (0.5), not zero. It is persisted on issues (`metadata.likelihood` / `metadata.likelihoodFactors`), returned with every attack-path search result, and the explorer breaks score ties by it. `RiskScoreInput.reachabilityRestricted` reflects `lambda_exposure_restricted` / `collection_restricted` vertices.
- **Fix simulation**: `GET /attack-paths/simulate?ruleId=…` (Viewer + expensive-query limiter) re-runs the rule against the live graph — bounded at 200 matched paths and 10 ranked edges — and counts, per edge, how many of the matched paths traverse it, ordered by paths cleared then worst cleared likelihood. Nothing is mutated; removal is simulated over the returned paths. The issue page gains a "What removes these paths" panel that runs the simulation on demand and shows `clears N of M matched paths · worst likelihood P%` per fix, with empty and error states.

### Changed

- **`extractRulePath` is shared**: the driver-result parser moved to `rule-path.ts` and is exported (with the `RulePath` type), so the rule runner and the simulation API read the same result shape instead of duplicating it.

### Notes

- The roadmap's third P2 exit item — recomputing predictions immediately from incremental-collector deltas — remains open: incremental writes are picked up by the next scheduled evaluator run, and an event-triggered dispatch needs a scheduling surface decision.

## [Unreleased] - Exploitability (P1)

### Added

- **Amazon Inspector collection**: the collector's `inspector` stage writes one `Vulnerability` vertex per active CRITICAL or HIGH finding — the finding ARN as id, plus `cve_id`, `severity`, `cvss_base_score` (highest CVSS base score, falling back to Inspector's own score), `exploit_available`, `fixed_versions`, `inspector_score`, and first/last observed — and a `HAS_CVE` edge from the EC2 instance, Lambda function or ECR image the finding affects, matched by ARN against the vertices other stages collected. Inspector not being enabled records the stage `SKIPPED` with the reason rather than an empty success; findings are capped at 5000 per account/region with the truncation logged, and Inspector ARNs are excluded from tag lookups. New IAM read: `inspector2:ListFindings` on the spoke `SecurityGraphCollectorRole` policy and `khalifa-data` `PlatformRead` — a policy widening that requires the operator's confirmation before it is applied to member accounts (AGENTS.md §1.1).

### Changed

- **RULE-003 is live**: renamed "Internet-Exposed Workloads with Critical CVEs" and enabled. It matches a CRITICAL finding (CVSS 9.0+) on an internet-exposed EC2 instance, Kubernetes pod or Lambda function — on the workload itself or on a container image running on it — using edge steps so the drawn path keeps its edge labels. Auto-ticketing stays off until its firing rate is observed on real Inspector data; the REVIEWED_MAPPING entry (KH-VULN-1, "critical CVEs, on exposed workloads only") is unchanged.
- **Exploitability in the risk score**: `RiskScoreOutput.factors.exploitabilityContribution` (additive, at most 15 points: `cvss/10`, +0.2 when an exploit is known, capped at 1.0). Findings without CVE data keep exactly the scores they had — the zero-value CVSS weight the engine removed is not restored as a reweighting. The scoring factors and the audit trail explain it like every other factor.
- **UI**: `Vulnerability` facts (CVE, severity, CVSS, exploit known, fixed-in, Inspector score) render on the issue page's involved resources, and the scoring-factors card labels the new factor.

## [Unreleased] - Upstream parity (2026-10)

### Added

- **In-repo trust center**: `scripts/trust-center-sync` reads the sanitized publishable endpoint through the Cloudflare Access service token and writes `trust.config.json` + `build-meta.json` — statuses only, failing closed on `STALE`/`MISSING` records or transport errors. `trust-center/` renders those plus a hand-edited `site.config.json` into a dependency-free static site, deployed nightly to Cloudflare Pages by the `Trust center sync` workflow. No external fork; a tripwire rejects ARNs, account IDs, and access-key patterns before anything is published.
- **Batched auto releases**: the auto-tag job cuts a release only after `KHALIFA_RELEASE_MIN_COMMITS` commits (repository variable, default 10) have landed since the previous tag — merge commits bump minor, everything else patch — and dispatches the Release workflow itself when the optional `GH_KHALIFA` PAT is absent.
- **Complete EKS example**: `deploy/terraform/examples/complete` wires `khalifa-registry` → `khalifa-data` → `khalifa-eks` against an existing cluster, creates the External Secrets IRSA role for the runtime secret, and supports a two-phase apply (infrastructure and images first, then the release).
- **Terraform test coverage**: the `khalifa-eks` module and the complete example now have `terraform test` suites (release settings and values pass-through; chart-value composition, IRSA annotations, ExternalSecret mapping, ESO role scope), `khalifa-data` pins the `runtime_secret_name` output, and the deployment validation script runs them.
- **Upstream parity port**: the deployed fork's lambdas (runtime dispatcher, least-privilege sweep, DSPM scanner, IAM posture, GuardDuty findings, policy statements), CIEM/policy evaluator, SigV4 Neptune client, issue lifecycle and CIS reconciliation engine, API/UI surfaces, Helm chart, and Terraform modules were ported into this repository, with deployment identifiers scrubbed and configurable.

- **SOC 2 and ISO 27001 as mapped frameworks**: 26 curated requirements cite the canonical controls (`packages/risk-engine/src/framework-citations.ts`), and each requirement's status aggregates its mapped controls — any FAIL fails it, and manual or unevaluated controls keep it from passing. One canonical assessment pass serves every framework: mapped reports derive from the canonical ones (`derivedFrom`), write no evidence rows, and never duplicate an evaluator. The API lists them, and control pages link both ways ("Evidenced by" / "Cited by framework requirements").
- **Trust center publishes mapped frameworks**: `/compliance/reconciliation/publishable` now includes mapped requirements, gated on every mapped control being reconciliation-publishable (CIS) or assessed PASS/FAIL (Khalifa baseline report); the sync tool emits framework-tagged domains, and the in-repo site groups controls per framework. An unreadable baseline report leaves mapped frameworks unpublished rather than failing the CIS response.

- **AGENTS.md**: instructions for AI agents and automation — a secure AWS install workflow (identity verification before writes, secrets never leaving Secrets Manager, explicit human confirmation gates for destructive or widening changes, digest-pinned images, verification gates, rollback limits) plus the repository conventions agents must follow (load-bearing files, data hygiene, change discipline).

- **Continuous-monitoring proof on the trust center**: the publishable endpoint now publishes the staleness window it enforces (`maxAgeHours`, 24h), the sync records the assessment age (`recordAgeHours`), and the site's "Continuous monitoring" section states the assessment and publication cadence plus the automatic-unpublish rule — when the last assessment is older than the window, every framework leaves the page until assessments resume. A `monitoring.staleAfterHours` claim in `site.config.json` that contradicts the API's value fails the build, so the page cannot promise a window the API does not enforce.

- **Trust-center transparency sections**: `site.config.json` now drives security practices, subprocessors (with last-updated), public documents (link or request-access mailto), FAQs, a status-page link, and an RFC 9116 `/.well-known/security.txt` emitted when a security email is configured. The sync publishes a machine-readable questionnaire answer sheet (`questionnaire.json`, statuses only) and a rolling posture changelog (diffed from `posture-state.json`, newest first, capped at 20) rendered as "Recent posture changes". `SECURITY.md` documents the disclosure policy; OPERATIONAL section J.1 is the step-by-step go-live runbook.

- **PCI DSS and NIST SP 800-53 as mapped frameworks**: 26 further curated requirements join SOC 2 and ISO 27001 — PCI DSS v4.0 (11: network security, secure configuration, data protection, vulnerability management, access control, logging and monitoring) and selected NIST SP 800-53 Rev. 5 controls (15: AC-2/AC-6, AU-2/AU-6, CM-6, CP-9, IA-2/IA-5, RA-5, SC-7/SC-8/SC-12/SC-13, SI-2/SI-4). One canonical assessment pass serves all six frameworks; the trust center, questionnaire sheet, API, and UI pick them up automatically.

- **ReDoS-safe IAM wildcard matching**: `globMatch` (`packages/risk-engine/src/glob.ts`, re-exported for the lambdas as `lambdas/shared/glob.ts`) matches `*` and `?` iteratively — at most pattern length × text length steps — so IAM policy text can no longer make a generated regex backtrack exponentially.

- **`GraphNode.clearProperties`**: a writer can list properties to remove from an existing vertex because the source no longer reports them (a removed tag); the clear applies only when the write is newer, identity and reconcile bookkeeping (`id`, `arn`, `account_id`, `active`, `source_updated_at`, `collection_scope`, `collection_region`, `collection_run_id`) can never be cleared, and a key that is both set and cleared is rejected. `test/gremlin/Dockerfile` builds the hardened, pinned Gremlin 3.7.1 image, and `lambdas/graph-writer/graph-repository.graph.test.ts` (a new `graph-writer` project in `packages/risk-engine/jest.graph.config.js`, excluded from the default jest run) exercises chunked writes, reconcile, and clearing against a real server.

- **Collector coverage for role paths, instance profiles, Lambda exposure, and generic secrets**: every edge to an IAM role resolves through `roleVertexId` (`lambdas/collector/src/iam-ids.ts`), which strips the role's path, so a Lambda's `/service-role/` role ARN and path-carrying SSO trust principals no longer point at vertices that do not exist; EC2 instances get `HAS_IAM_ROLE` edges to the roles behind their instance profiles (`instance-profiles.ts`); Lambda functions record their function URLs and invoke policies (`lambda-exposure.ts`) as `function_url_auth_type`, `function_url_public`, `public_invoke_policy`, or `lambda_exposure_restricted` when the role may not read them; Secrets Manager secrets and SSM parameters are collected generically with age and rotation facts (`secret-ages.ts`). The spoke policy and `khalifa-data` `PlatformRead` gain `lambda:GetPolicy` and `lambda:ListFunctionUrlConfigs`.
- **Principal-aware resource policy statements**: statements now carry `principal_is_anyone`, `principal_account_ids`, and `principal_org_restricted` (the operators and condition keys that actually restrict to an organization), and an Allow statement to a foreign account's `:root` emits a `SHARES_WITH` edge.
- **Production-account marking**: `PROD_ACCOUNT_IDS` (validated 12-digit account IDs, default empty) sets `is_prod` on collected account vertices, and the inventory warns when a configured ID is not collected.
- **DSPM scanner SQS opt-in gate**: the event path scans only buckets tagged `dspm-scan=true` (memoized, fails closed), and `DSPM_SCAN_MODE=off` returns before any scan.
- **Collector timing in its logs**: `Collection complete` / `Collection incomplete` now carry `durationMs`, `writeMs`, and the five slowest stages.
- **Fair organization collector runs**: work items are shuffled (injectable RNG) so a run's deadline does not starve the same accounts every time.

- **CIEM pass-role escalation detection**: the policy evaluator now reports a principal that can pass a same-account admin role to a compute service the role trusts and create that service's compute (Lambda, EC2, CloudFormation, Glue, SageMaker, CodeBuild, ECS action sets) as a `pass_role` escalation path. `iam:PassRole` grants honour `NotResource` and `iam:PassedToService`; unmodelled conditions only ever report more, never hide a path. Paths carry the `via` service principals and are written as `CAN_ESCALATE_TO` edges with a distinct `can-escalate:pass-role:` id (a trust path between the same pair keeps its own edge) plus `via_services`. RULE-030 excludes these links and RULE-034 consumes them.

- **Secrets inventory**: `GET /secrets` lists Secrets Manager secrets, SSM SecureString parameters and plaintext String parameters with their rotation, access age, classification and sharing facts; `GET /secrets/reader-counts` and `GET /secrets/:arn` resolve who can read a secret from identity and resource policies (the same `globMatch` matcher the evaluator uses), with `getResources`/`listSecrets`/`getSecret`/`secretReaderRows` on the Neptune client. The UI gains a Secrets section (list with filters, facets and per-row issue counts; detail with facts, readers and what-to-fix steps) and a `SearchSelect` component also used by the resource label picker.
- **Secret-sharing and admin-key risk rules**: RULE-031 (admin IAM user with an active access key), RULE-032 (prod secret shared outside `PROD_ACCOUNT_IDS`), RULE-033 (secret shared with another collected account) and RULE-034 (pass-role to compute, consuming the G5 edges); RULE-006 now reads `external_account_id`, RULE-009 keys on `is_internet_exposed`, RULE-010 is rewritten around resource-policy shares, and RULE-003 walks workload → image → CVE. Rules can cap severity with `maxSeverity` (`cappedSeverity` in the runner keeps the risk score), and the Khalifa baseline gains KH-IAM-3 while KH-SEC-1 covers the new share rules; no citations were added to the mapped frameworks for KH-IAM-3. **Auto-ticketing stays off for RULE-006 and RULE-031–034** until their firing rate is observed (the plan's open decision §7.2).
- **Issue detail involved resources**: `GET /issues/:id` returns every resource involved in the match, not only the vertices the drawn attack path crosses (via `getResources`, capped at 200, failure-tolerant), and keeps deleted resources as labelled placeholders; the issue page shows each resource's evidence facts and groups SecurityHub findings by fix package. The attack graph renders deleted resources distinctly.
- **Slack webhook via Secrets Manager**: when `SLACK_WEBHOOK_URL` is set at deploy time the CDK stack creates `khalifa/slack-webhook` and the risk engine resolves it through `SLACK_WEBHOOK_SECRET_ARN` (bare URL or `{"SLACK_WEBHOOK_URL": …}` JSON) instead of a plaintext Lambda environment variable.
- **`AssessmentRun` and unassessed account/Regions**: `ComplianceEngine.runAllAssessments()` returns `{reports, failures}` (exported as `AssessmentRun`), and `perAccountRegionResult` accepts an `unreadable` query so controls can leave account/Regions whose state was not readable unassessed and count them as `accountRegionsUnreadable` — CIS 3.6 uses it for KMS keys the collector could not read (`collection_restricted` stubs).

### Changed

- **Releases no longer require AWS configuration**: digest-only image publishing activates only when `KHALIFA_AWS_ROLE_ARN` and the ECR repository variables are set; without them a release ships Lambda archives, the Helm chart, the `khalifa-eks` bundle, the SBOM, and checksums, recording `published: false` in `release-manifest.json`.
- **`khalifa-registry` takes `github_repository`** (plus an optional `github_oidc_subject_prefix`) instead of hardcoding the publishing repository, and the S3 access-log destination is implemented with inline module resources rather than a private external module.
- **Helm schema allows `mountIn: dspmScanner`**, matching the scanner template, so the DSPM scanner can receive the graph-writer token through External Secrets.
- **Compliance documentation corrected**: the evaluated frameworks are CIS AWS Foundations v3.0.0 (47 controls) and the Khalifa baseline (41 controls), 55 automated; the README no longer claims SOC 2 or ISO 27001 evaluations.
- **UI dependency security bump**: `next` moves to `^16.4.2` (resolved 16.4.3) and the lockfile brings `body-parser` to 1.20.9, clearing the new high/critical advisories (the Next.js Image Optimization and `use cache` RCEs, the Next.js Server Actions DoS, and the body-parser trailing-bytes DoS); the now-resolved `GHSA-vfj7-8cjw-p6xm` suppression is removed from the npm-audit baseline.
- **Policy matching uses the shared `globMatch`**: the policy evaluator's condition evaluator and parser replace their local generated-regex wildcard matcher with the iterative one, so policy text can no longer make matching backtrack. A user's group policies are also unioned in (`MEMBER_OF`, deduplicated) when resolving effective permissions.
- **Helm `collection.prodAccountIds`** (validated 12-digit IDs, default empty) renders `PROD_ACCOUNT_IDS` for the collectors, matching the account-inventory input.
- **REVIEWED_MAPPING reviewed for the new rules**: RULE-031/032/033 map to KH-IAM-3/KH-SEC-1 and RULE-034 to KH-IAM-2, each with a reason, and RULE-009/010 `why` texts updated — the pinned mapping test now enforces 34 rules.
- **Reconciliation publication follows Security Hub**: Security Hub is the CIS v3.0.0 reference and has been the more accurate side of every disagreement investigated. Each requirement now records `securityHubStatus` (FAILED when any account/Region fails, otherwise PASSED), `securityHubNoData`, `securityHubNotEvaluated`, `stableSince`/`stableDays` (restarted by a status change, missing data, a record gap or a `STALE` record) and `blockedBy` (`NOT_ALLOWLISTED`, `NO_SECURITY_HUB_RESULT`, `SECURITY_HUB_NO_DATA`, `NOT_STABLE_LONG_ENOUGH`); a requirement is publishable when allowlisted, Security Hub has a result with no missing data, and the status has held for `minAgreementDays`. The Khalifa comparison, disagreements and `agreeingSince` stay in the record for triage but no longer block. Mapped requirements keep gating on their canonical controls' publishable flag, which now follows Security Hub (plan open decision §7.1: coexistence).
- **Assessment coverage must be fresh**: per-account and per-account-Region controls count an account only when its collection stage `SUCCEEDED` within `COLLECTION_MAX_AGE_MS` (8 hours, two collector runs). `complete: true` alone counted a SKIPPED stage (the global IAM/S3 stages are skipped in every Region but the first) as fresh coverage, so IAM and S3 controls could pass on failed or days-old data.
- **Gremlin test image is built, not copied**: `mirror-gremlin-server.yml` builds `test/gremlin/Dockerfile` (Gremlin Server 3.7.1 pinned, with `ca-certificates` upgraded from the Alpine security repo for the CVE the upstream image ships) and pushes it to GHCR; the graph-queries job pins that digest and keeps the `GREMLIN_SERVER_IMAGE` repository-variable override (plan open decision §7.3).
- **Build and runtime hygiene**: `.dockerignore` excludes local secret files (`.env`, `.env.*`, `*.pem` and their `**/` forms); `.nvmrc` moves to 24.22.1; the Dockerfile pins the current Chainguard `node` digests and asserts Node v26.12.1; the CDK stack's least-privilege-sweep Lambda joins every other function on `NODEJS_24_X` (plan decision §7.4: folded into this phase). The `next`/`body-parser` audit-driven version bumps already shipped in the baseline refresh.

### Fixed

- **Graph chunks are no longer written twice**: a chained chunk yields one traverser, not one per element, so the old "returned N of M elements" check rejected every full chunk and re-ran it element by element — about 26 Neptune round trips instead of one, with duplicate-write conflicts (`Edge with id already exists`, `ConcurrentModificationException`) and writes outlasting the 30-second query timeout. Each chunk now aggregates the ids it wrote and ends in `cap()`, so one round trip covers the whole chunk; an unreadable result still falls back to element-by-element writes, and an edge the chain did not write (missing endpoint) is counted as skipped rather than failed.
- **Reconcile drops stale elements in batches**: a single drop of every stale element can outlast the query timeout (20 days of skipped cleanup would not finish). Reconcile now deletes at most `RECONCILE_BATCH_SIZE` (1000) elements per round, loops until a batch comes back short, and logs a warning when the batch cap is reached so the rest drops on the next run.
- **Edges to IAM roles with a path were dropped**: role vertices are `role/<RoleName>` without the path, but several stages built edges from the path-carrying ARN (`/service-role/` from Lambda functions, `/aws-reserved/` from SSO trust principals, duplicate `IamRole` vertices from the cross-account stage), so RULE-009 and the Lambda half of RULE-004 never matched those edges. Everything now goes through `roleVertexId`, and the cross-account stage points trust edges at the same vertex.
- **Exposure is not cleared when the network stages failed**: `is_internet_exposed` is written `true` or `false` every run, but a resource exposed only through a public subnet reads as unexposed when the subnets or internet-gateways stage failed. In that case (and when a Lambda's exposure could not be read) the collector now leaves the previous value in place, and an EC2 instance that lost its public IP clears `public_ip`.
- **Credential report stage no longer records an empty collection as complete**: with no current report the collector asked IAM to generate one and returned no rows while still marking the stage complete, so CIS 1.5 failed accounts whose root credentials were removed and 1.10/1.12 could pass on passwords that were never read. The stage now generates the report and waits up to 60 seconds for it, and fails when none becomes ready, leaving those controls unassessed instead of wrong.
- **KMS keys the collector cannot read are recorded as restricted stubs**: a key whose policy denies `DescribeKey` used to be skipped, so its account/Region passed controls with the key's rotation unknown. It is now written as a `KmsKey` stub with `collection_restricted: true` (readable keys set `false`).
- **Secret collections no longer fail the stage on denied reads**: a denied `DescribeSecret` or `GetResourcePolicy` keeps the secret from the `ListSecrets` entry with `collection_restricted: true`, and an SSM parameter ARN is built with exactly one slash.
- **ExternalAccount vertices are no longer re-scoped**: the scoping pass overwrote the trusted account in `account_id` (and one account's reconcile could drop another's trust), so RULE-006 could never match; ExternalAccount is now left unscoped like the Internet and AWS-managed-policy vertices.
- **Stale tags are cleared and ECR digest ARNs skipped**: tag-derived properties the latest successful tag lookup no longer returns are cleared (collector-set keys and keys written by other writers are kept), and `isTaggableArn` skips `repository/name@sha256:…` ARNs that made the Tagging API reject the whole batch.
- **One control's evaluation error no longer skips the rest of the run**: `runAssessment` saves its report and then threw on any control error, and `runAllAssessments` stopped there — one CIS 3.4 timeout ended both attempts after the CIS report, with no `KHALIFA_BASELINE` report, no mapped reports and no `CIS_RECONCILIATION` record. `runAllAssessments` now runs every framework, the mapped derivations, and returns the failures; the compliance runtime reconciles first and then fails the job, so the error is still seen.
- **CIS 3.4 timed out on Neptune**: a traversal joining every CloudTrail trail against every S3 bucket, re-run up to three times, hit the 30-second query timeout and reported `NOT_EVALUATED`. It now reads the trail bucket names, then which of those buckets lack access logging, as two short queries; bucket names are validated against S3's naming rules before they are interpolated into a query.
- **Security Hub passes where nothing was evaluated counted as passes**: Security Hub reports a control `PASSED` with reason `CONFIG_EVALUATIONS_EMPTY` when AWS Config evaluated no resources, and those made up most of the passes behind several requirements. Reconciliation now treats such a finding as no result (`SH_NO_RESULT`): a Khalifa FAIL for the same account/Region fills the gap as FAILED, a Khalifa pass never does, and a requirement with only such findings is blocked (`NO_SECURITY_HUB_RESULT`).
- **Stability no longer spans gaps in records**: a requirement's agreement carried forward from the previous record however old it was, so after the 2026-10-14 to 19 compliance failures several requirements showed 10 days of agreement, 5 of them with nothing compared. A previous record more than `MAX_RECORD_GAP_MS` (6 hours) old now restarts stability, and no agreement counts from before `AGREEMENT_EPOCH` (the first record after that gap).

## [Unreleased] - Phase 0

### Added

- **Trust-center publishable endpoint**: `GET /compliance/reconciliation/publishable` returns only the CIS requirements in the latest `CIS_RECONCILIATION` record that are publishable and allowlisted, as `{requirement, title, section, status}`, with `status` `OK`, `STALE` or `MISSING` for the record. A `STALE` record, one older than 24 hours, or no record at all lists nothing; a read error is a 500, never an empty list. No account IDs, Regions, counts or disagreements leave Khalifa. Its only caller is the trust-center sync, authenticated by a Cloudflare Access service token whose client ID is `reconciliation.trustCenterSyncClientId` (`TRUST_CENTER_SYNC_CLIENT_ID`). That token's signed Access JWT has no email, so it gets no role and every other route still refuses it; staff roles, Admin included, cannot call the endpoint. Empty by default, so nothing is accepted.
- **CIS reconciliation against Security Hub**: at the end of each compliance run, Khalifa reads Security Hub's CIS v3.0.0 control findings through the audit account's read-only `khalifa-securityhub-reader` role and compares them with its own CIS report per requirement × account (× region for regional controls). Outcomes are `AGREE_PASS`, `AGREE_FAIL`, `DISAGREE`, `KHALIFA_AGGREGATE_ONLY` (Khalifa reports only an org-wide count; an org-wide PASS that Security Hub fails is still a `DISAGREE`), `KHALIFA_NO_RESULT` and `SH_NO_RESULT`. Each run stores a `CIS_RECONCILIATION` record in the reports table with the disagreeing accounts and, per requirement, how long it has agreed without a break. A requirement is publishable only after `reconciliation.minAgreementDays` (default 5) of agreement and only if it is in `reconciliation.publishAllowlist` (default empty, so nothing is). If Security Hub can't be read, the record is `STALE`: nothing is publishable and every agreement restarts. The compliance run itself never fails because of reconciliation. Disabled until `reconciliation.securityHubRoleArn` is set; `khalifa-data` grants the compliance role `sts:AssumeRole` on that ARN only when `securityhub_reader_role_arn` is set. The Security Hub control → CIS requirement map is checked against the stored source-of-truth page by a test.
- **Per-account CIS evidence records which accounts were assessed**: per-account and per-account-region controls now include `assessedAccounts` / `assessedAccountRegions` alongside the failing ones, so an account missing from the failures can be told apart from one that wasn't evaluated.

### Changed

- **22 CIS controls report per account or per account and Region**: these controls counted violations across the whole graph, so reconciliation could only mark them `KHALIFA_AGGREGATE_ONLY` and never compare them with Security Hub, which scopes them to the account or Region. Each now fails the accounts (1.4, 1.10, 1.12, 1.14, 1.15, 1.17, 1.22, 2.1.2, 3.2, 3.4, 3.5) or account/Regions (1.20, 2.3.1-2.3.3, 3.6, 3.7, 5.1-5.4, 5.6) with a violating resource, among those whose collection stage completed, and keeps the violation count as `violations`. An organization trail is one vertex for every member, so a failing one fails every assessed account for 3.2, 3.4 and 3.5. 1.12 checks access keys and console passwords in one query. 1.15 now waits for AWS-managed policy vertices before failing anything: per account, a zero elsewhere is no more trustworthy than before.
- **Issue page shows what made each resource match**: the Involved resources card listed only each resource's type, name and account ID; the facts behind the match were visible only by reading the graph. Each resource now shows its facts from the latest collection, read from the attack-path vertices the page already receives: for an access key its status, age and last use; for a security group rule its direction, protocol, ports and source; for a finding its title, severity and states; and so on per resource type, with a generic fallback for types without a template. The facts the rule's query matched on are highlighted with the rule's condition beside them, the account shows its name, and a resource that has left the graph says so. The card notes when the values were collected.
- **Issues list newest first**: the list had no creation order. With no status or several statuses `GET /issues` scanned the table in no order, and with one status or rule it used `StatusIndex` / `RuleIdIndex`, sorted by `updatedAt`, which the rule runner rewrites on every run. A new `StatusCreatedIndex` (`status`, `createdAt`) is read per status in creation order and merged, so the order holds across statuses and Load more. `GET /issues` takes `order=desc` (default) or `asc`; a single rule is now a filter on that index rather than a `RuleIdIndex` query. The page token is checked against the query's order and statuses and the exact index key shape before it is used. Until the index exists the first page falls back to the previous order. The Created column header toggles newest or oldest first and survives Clear filters. Apply the index (Terraform `khalifa-data`, or the CDK stack) and wait for it to be `ACTIVE` before deploying the API.
- **Issues page summary and filters**: the four severity tiles are replaced by one summary card showing total issues split into open, suppressed, and resolved, and a severity bar. Clicking a status or severity filters the list, and each side recounts for the other's selection. It reads the new `GET /issues/summary`, which counts every severity and status through `StatusIndex`, projecting only `severity`. The filter bar is gone: Rule and Team have multi-select funnels in their column headers, the Issue column shows only the title, and the Resources column is removed. `GET /issues` accepts several `ruleId` values (up to 50). The nav bar and card headers are tinted blue and inset panels light orange.

### Fixed

- **CIS 1.5 passes accounts whose root user has no credentials**: Security Hub IAM.9 passes "if root user credentials aren't present in the account", as with AWS Organizations central root access. Khalifa failed those accounts because the credential report's `password_enabled` was stored as `value === 'true'`, so a removed root password (`false`) looked the same as a normal one (`not_supported`). The collector now records `root_credentials_present` on the root row (no password, access key or signing certificate means false), and 1.5 passes an account whose root has MFA or no credentials. Found by the reconciliation: 9 accounts disagreed with Security Hub.
- **CIS 1.4 and 1.5 read the root user from the account vertex**: list-accounts writes `arn:aws:iam::<account>:root` as an `AwsAccount` before the IAM stage writes root posture (`mfa_enabled`, `HAS_ACCESS_KEY`) to the same id, and an upsert never changes a label. Both controls matched `IamUser` only, so 1.5 failed all 25 accounts (Security Hub IAM.9 passes the audit account, whose `AccountMFAEnabled` is 1) and 1.4 could not see a root access key. They now match `hasLabel('IamUser', 'AwsAccount')`.
- **Accounts configured by ID now carry their Organizations name**: with `COLLECTION_ACCOUNT_IDS` set, the inventory wrote each `AwsAccount` vertex with no `name`, so the attack path rail, graph bands, and `GET /accounts` showed bare 12-digit IDs. The organization inventory now calls `ListAccounts` once per run and copies the name of every listed account it finds. Nothing else changes: listed accounts are still collected as `ACTIVE` whatever Organizations reports, an account it does not return stays nameless, and a hub that may not list accounts logs a warning and keeps collecting without names. The incremental collector does not make the call.
- **Issue status changes record who, when, and why; suppressions expire**: the suppress route read a `reason` and then dropped it, so a suppression kept no reason, actor, or date, never expired, and a suppressed issue stayed suppressed even after its problem was fixed. Resolution kept no time or reason either. Every status change now goes through one conditional write that pins the status it read and appends `{from, to, at, by, reason}` to `statusHistory` (newest 50 kept). Resolving stamps `resolvedAt` and `resolvedReason` (`No longer matched by RULE-xxx`). Suppressing requires a reason (1-500 characters) and an `expiresAt` within 90 days, takes the actor from the verified token rather than the body, and stores `suppression` with the severity at the time. On each run the rule-runner resolves suppressed issues that stopped matching, and reopens a suppression once it expires or when the issue's severity rises above the suppressed severity. Suppressions made before this release have no `suppression` record and reopen on the first run. The issue page shows a status badge, a Status card with the details and history, and requires a reason and a duration (7, 30, or 90 days) to suppress; the issue list gains a Status column with the resolved date or suppression expiry. Issues resolved before this release show that their resolution time was not recorded.
- **Posture trends record issue churn and only list metrics that are written**: the rule-runner now records `issuesCreated` and `issuesResolved` per day. `PostureTrendStore.increment()` uses `UpdateItem` with `ADD`, so every run's count is summed into the day's row instead of the last 4-hour run replacing it. `exposedResourcesByType` and `failedControlsByFramework` are removed from the API and UI because nothing ever wrote them. `openIssuesBySeverity` is still the total open count, and each run now also stores that total split by severity in the row's `sample`. The API returns only those four counts, as `bySeverity`. The Trends page lists the newest day first. On Open issues it shows each severity's change from the previous day next to the total's change (the first day with a split shows counts; earlier days show none). It colours deltas by each metric's direction (more resolved issues is green), names the baseline and comparison dates instead of "start" and "yesterday", draws no bar for a zero day, and no longer says lower is better on every series. The CDK risk engine role gains `dynamodb:UpdateItem` on the trends table; the Terraform role already had it.
- **Reconcile failed every account that had stale elements**: the drop traversal ended in `iterate()`, which the gremlin 3.8 driver encodes as a `discard` step that Neptune's TinkerPop 3.7 engine rejects (`InvalidParameterException: Unable to find Traversal steps for the graph operator: discard`). The graph-writer returned a permanent 500, so since v1.36.0 the org-collector Job failed for the 17 accounts whose previous run had retired anything (`17 operations failed: Graph writer returned 500`). The drop now terminates with `next()`; a test forbids `iterate()` on the repository's traversals.
- **RULE-018 exceeded the chart's Neptune result limit**: `config.neptuneMaxResults` defaulted to 1000 while RULE-018 produces one path per active critical or high Security Hub finding on an exposed resource (814 on 2026-09-19 and growing), and the runner rejects an over-limit result outright, failing every scheduled rule-runner run. The default is now 10000, the schema maximum.
- **Attack path explorer default depth is 4**, the cap for Viewers since v1.38.0; the previous default of 6 was rejected on the first click for every Access user.
- **Resource links and issue attack paths in the API**: `extractVertex` let a collector node's `id` property (the resource's short name) overwrite the `T.id` ARN, so the resource explorer linked to `/resources?arn=<name>` and the API rejected it, and issue attack paths drew nodes whose ids never matched their edges (no arrows, no crossings). Token keys now win; a string `id` stays a property. Issue detail looks each path vertex up once instead of twice per segment, and resource and neighbour lookups use the vertex id instead of an `arn` property scan.
- **Rules wait out Neptune memory-limit storms**: Neptune Serverless rejects every path query with `MemoryLimitExceededException` for a minute or two after a burst of heavy ones (the same RULE-018 query answered in 0.5 s, failed instantly five times in a row, then answered in 0.5 s again; capacity stayed at 16 NCU), which failed the 01:30Z rule-runner on both attempts. The shared client's sub-second retries cannot outlast that, so the runner now re-runs a rule's query after 5 s, 15 s, 30 s, 60 s, and 60 s before recording the failure; non-retryable errors still fail immediately.
- **Collector crashed on large accounts**: aggregating a service's results with `nodes.push(...result.data.nodes)` threw `Maximum call stack size exceeded` once an account produced a few hundred thousand nodes (prod and qa), which failed the whole org-collector Job on every schedule and retried it into the rule-runner's window. Growable lists are appended with a loop everywhere (collector, pagination, rightsizer, DSPM samplers). The runtime now logs the account, attempt, and stack when an account's collection throws, and the stack of the final failure.
- **Reconcile now runs over HTTP and removes stale elements**: the collector's per-run reconcile was stripped client-side and refused server-side, so nothing written by an earlier run was ever retired. `/mutations` now accepts a validated `reconcile`, and the repository deletes the vertices and edges in the scope that the completed run did not re-emit (nothing consumed the previous `active` / `tombstoned_at` markers, and rules kept matching retired resources). Equality filters lead the reconcile traversal, most selective first.
- **Rule paths carry edge labels**: rule templates traverse `outE(...).inV()` / `inE(...).outV()` instead of `out()` / `in()`, and the runner splits the alternating path into vertices and edges, so `pathSummary.edgeType` is the edge label rather than the next vertex's label.
- **S3 stage survives a bucket-policy denial**: a bucket whose policy denies the collector is recorded with `configuration_access_denied: true` instead of failing every bucket in the account.
- **Chart**: `dspm-scanner` is a valid NetworkPolicy component and the graph-writer ingress admits it, so environments no longer need to filter it out of `egressCidrs`; it is removed from the Neptune egress list it never used.
- **DSPM scanner**: `tagged-only` now gates sampling: only buckets tagged `dspm-scan=true` are read (`GetBucketTagging`, granted to the IRSA role and the CDK role). The IRSA role gains `lambda:ListFunctions`, which the Lambda environment scan always needed; the CDK grants gain the object-level S3 resource form, `macie2:DescribeBuckets`, and `lambda:ListFunctions`.
- **API graph reads showed `unknown` labels and no names**: the API submits bytecode through the shared Neptune client, and for bytecode the driver returns `Traverser` wrappers (`{ object, bulk }`) that the parser then read as the vertex. The shared client now unwraps traversers (expanding `bulk`), which fixes the resource explorer, issue-detail attack paths, neighbours, trust graph, and escalation paths.
- **Attack Path Explorer failed on every search**: both path queries used `.until(...).times(...)`, which TinkerPop 3.7 parses as two `repeat` steps (`The repeat()-traversal was not defined`). They now use one `until(or(target, loops().is(gte(max))))` guard, the pattern RULE-005 already uses.
- **Risk rules never produced issues from real Neptune results**: the runner read each path element as a plain object, but the Gremlin driver delivers `path().by(valueMap(true, …))` elements as `Map`s keyed by the `T.id` / `T.label` enum values with list-wrapped values, so every vertex came back without an id or label and was silently dropped as a non-resource. The runner now reads that shape (and the legacy plain-object shape), unwraps single-valued lists, and rejects a path whose vertex has no id instead of skipping it.
- **Read queries retry `MemoryLimitExceededException`**: the shared Neptune client treats it as transient, like `ConcurrentModificationException`; on Neptune Serverless it surfaces sporadically for reads while the collector is writing.
- **Transient Neptune write failures are retried per element**: `MemoryLimitExceededException` joins `ConcurrentModificationException` and `ConstraintViolationException` in the graph-writer's per-vertex / per-edge retry (6 attempts, 50 ms doubling). Measured on Neptune Serverless at 16 NCU, roughly one in twelve concurrent tiny writes fails this way and the same write succeeds on retry; previously one such failure anywhere in a batch failed the whole batch, the collector replayed the batch up to five times, and repeated hits re-scanned the account.
- **Neptune Serverless defaults**: `khalifa-data` now defaults to 16 min / 32 max NCU. At the previous 2.5 NCU default an idle cluster rejected single-vertex writes with `MemoryLimitExceededException` and `ConcurrentModificationException`; writes only succeeded once the instance had scaled to 8 NCU or more, and failed again for a few minutes on every scale transition.
- **Graph writes use deterministic ids**: vertices are created with `T.id` = ARN and edges with `T.id` = `khalifa_edge_id`, and every lookup is an id step. The edge create branch previously resolved endpoints with a mid-traversal `V().has('arn', …)`, which Neptune's TinkerPop engine cannot serve from the index, so each edge scanned the whole vertex set twice (measured 700 ms+ per lookup versus 20 ms by id) and saturated Neptune Serverless with `MemoryLimitExceededException` and timeouts. `ConstraintViolationException` from a concurrent create of the same id is retried like `ConcurrentModificationException`. Graphs written by earlier releases carry random vertex ids and must be dropped once before this release collects.
- **Graph-writer failures name the element**: `Graph write failed for vertex <label> <arn>: …` / `edge <label> <from> -> <to>: …`, with the Neptune status code preserved for classification.
- **Collector merges nodes emitted by more than one stage** (IAM users and roles) before exposure, tagging, and writing, so a vertex is upserted once per batch and the Tagging API no longer rejects the request as a duplicate ARN.
- **Graph edges were never persisted**: edge upserts and edge reconcile set a Gremlin cardinality on edge properties, which Neptune rejects (`Property cardinality can only be set for a Vertex`). Every edge batch failed, so no traversal rule could match. Edges are now looked up by `khalifa_edge_id` alone (the label + endpoint scan is gone), and edges whose endpoints are not in the graph are skipped and counted (`skipped` in graph-writer responses and `skippedEdges` in collector logs) instead of failing the batch.
- **Graph-writer failure classes and collector retries**: transient Neptune failures (connection, conflict, timeout, and `MemoryLimitExceededException` while Neptune Serverless scales up from idle) return `503 {"retryable":true}`; anything else returns `500 {"retryable":false}`, and the shared Neptune client no longer treats Neptune status 500 (`InternalFailureException`) as retryable. Collectors retry a 503 or connection failure per batch with exponential backoff (`GRAPH_WRITER_RETRY_ATTEMPTS`, default 5) instead of re-scanning the account.
- **Account retries only for transient failures**: a denied API or collector-side error no longer re-scans the account three times and fails the Job. It is logged as `Collection degraded`, recorded on the `CollectionCoverage` vertex, and skips the account's reconcile. Only `THROTTLED`, `TIMEOUT`, and `TRANSIENT` stage failures are retried.
- **Collector stage failures that hit every account**: `DescribeFlowLogs` used the invalid `vpc-id` filter (`resource-id` is correct), failing the network stage wherever a VPC exists; local managed-policy ARNs were rebuilt from the name and lost the path (`/service-role/`), so `GetPolicyVersion` failed the IAM stage; a missing account password policy raises `NoSuchEntityException`, not `NoSuchEntity`; KMS keys whose key policy denies the collector (AWS-managed keys) are skipped instead of failing the stage; tag lookups only include ARNs the Resource Groups Tagging API accepts (no IAM `:root`, `:password-policy`, AWS-managed policies, or synthetic vertices); Security Hub findings truncate at 500 and set `findings_truncated` instead of throwing.
- **`s3:GetEncryptionConfiguration`**: `s3:GetBucketEncryption` is not an IAM action, so `GetBucketEncryption` was denied in every account. Fixed in the spoke template and the home-account IRSA policies. The spoke managed policy is now `CollectionPolicyV2` so StackSet instances still on V1 are identifiable.
- **Neptune Serverless floor**: `khalifa-data` exposes `neptune_min_capacity` (default 2.5 NCU) and `neptune_max_capacity` (default 8). At 1 NCU the first writes of every collector burst failed with `MemoryLimitExceededException`.
- **Rule result size**: every rule projects `path()` to the properties the runner reads (`arn`, name, and scoring inputs) instead of `valueMap(true)`, which carried whole policy documents through Neptune.
- **Explicit collection accounts skip Organizations ListAccounts**: `COLLECTION_ACCOUNT_IDS` is used as-is. Member-account hub-and-spoke collection no longer requires Organizations delegated admin.
- **Graph-writer Gremlin 3.8 remote bind**: use `traversal().withRemote(...)`. `graph.traversal().withRemote` is not a function in 3.8, so org-collector POSTs returned 503.
- **Home-account collector IRSA reads**: org-collector and incremental IRSA get the same collection actions as `SecurityGraphCollectorRole`. Home uses ambient credentials and has no spoke role.
- **Neptune ingest contention**: RULE-005 no longer uses `.times().until()` (two RepeatSteps, InternalFailure). Org-collector / compliance / rule-runner crons run every 4h, staggered. Graph-writer retries `ConcurrentModificationException` per vertex/reconcile and writes at concurrency 2. Collector fan-out matches that.

### Changed

- **CIEM graph access now uses SigV4 (completes the C1 auth item under D1)**:
  - `policy-evaluator` and `least-privilege-sweep` no longer read a Neptune password from Secrets Manager. They use the shared `NeptuneRuntimeClient`, signing with SigV4 exactly like graph-writer and the risk engine, so the execution role carries `neptune-db` permissions instead of `secretsmanager:GetSecretValue`
  - CDK: `PolicyEvaluatorRole` gets `neptune-db:ReadDataViaQuery`/`WriteDataViaQuery`; `LeastPrivilegeSweepRole` gets read only (its findings go to DynamoDB). `NEPTUNE_AUTH_SECRET_ARN` is gone from both functions
  - `NeptuneRuntimeClient` gained `bindings` pass-through and a `submit()` method that bypasses the instance result guard. The guard exists to stop unbounded reads from allocating without limit, but the CIEM lambdas deliberately page with `range()` and cap the total in `enumerateGraph`, so a legitimate page can exceed `maxResults` and would be rejected or truncated by `executeQuery`. `submit()` callers bound their own results; `executeQuery` keeps the guard
  - The Neptune auth secret resource is retained so the deployment does not delete a secret other tooling may reference; nothing in the stack can read it now. Removing it belongs to the data-protection workstream

- **Least-privilege IAM roles and scoped member assumption (D1 of the remediation plan)**:
  - CDK: the two shared execution roles are gone. `list-accounts`, `policy-evaluator`, `least-privilege-sweep`, `collector` and `incremental-collector` each get their own role with only the permissions they use. `list-accounts` no longer inherits the right to read the Neptune auth secret, which it never touches
  - CDK: hub `sts:AssumeRole` is limited to the approved `accountIds` and requires the configured `sts:ExternalId` condition, so the hub cannot even attempt an unapproved account. With no approved ids configured (organization-discovery deployments) the external ID condition still applies, and the resource stays a wildcard with a comment explaining why
  - Terraform: both `AssumeMemberCollector` statements in `khalifa-data` are scoped to `collection_account_ids` and carry the `sts:ExternalId` condition (from `random_password.collector_external_id`, marked `nonsensitive` because an external ID is a confused-deputy guard rather than a credential)
  - Terraform test asserts the scoped ARN, the external ID condition, and that the wildcard is gone

- **Scoring and compliance correctness (C2 of the remediation plan)**:
  - Compliance access-key controls now test the properties the collector actually writes and the risk rules already use: `1.10` (not rotated) uses `key_age_days`, `1.11` (unused) and the `A.9.2` composite use `last_used_days_ago`. Previously all three compared `last_used_date`, so `1.10` never flagged a long-lived but actively-used key and duplicated `1.11`
  - Risk scoring now populates `identityBlastRadius` from the CIEM properties on IAM roles (`is_admin`/`is_admin_role` → admin; `has_cross_account_trust` → cross-account), which were not projected before, so this 20%-weight factor was always zero
  - Removed the dead `cvss` factor: no vulnerability source feeds this system (`RULE-003` is disabled pending scanning), so the factor could only ever contribute zero while consuming 25% of the range. Weight is redistributed across exposure (0.3), identity (0.25), data classification (0.25) and environment (0.2). A finding with internet exposure, an admin identity, restricted data and a prod environment now reaches `critical` without needing a crown-jewel tag
  - `mergeDuplicateNodes` precedence is now explicit: a later stage only overrides a property when it supplies a defined value, so a later `undefined`/`null` can no longer erase what an earlier stage collected

- **CIEM fail-loud reads (C1 of the remediation plan)**:
  - `policy-evaluator` no longer swallows trust-edge and effective-permission read errors into empty lists: an empty result previously reported as "no escalation paths", indistinguishable from a healthy graph. A failed read now fails the run so the schedule and alarms see it
  - `least-privilege-sweep` distinguishes "no usage recorded" from "usage could not be read": a failed CloudTrail-usage read skips the principal (and increments a surfaced `usageUnavailable` count logged at error level) instead of treating it as zero usage, which produced recommendations to remove every action
  - `fetchUsedActions` accepts an injectable sender so the failure path is unit tested

- **CIEM query reshaping and bounding (B3 of the remediation plan)**:
  - `EffectivePermission` vertices are now read and written by their deterministic id (`eff-perm:<principal ARN>`, shared helper `effectivePermissionId` in `@khalifa/risk-engine`) instead of a property filter that scanned the whole label, in both the policy evaluator and the least-privilege sweep and in the API identity endpoint
  - IAM principals, trust edges, and effective-permission rows are enumerated with `range(low, high)` pages and an explicit `maxItems` cap (new `enumerateGraph` helper in `lambdas/shared`); previously each was one unbounded `submit` that materialized the entire label and OOMs or times out on a large organization
  - Fixed trust-edge projection: `fetchTrustEdges` read `from_label` / `to_label`, properties no writer ever sets, so every edge arrived with empty endpoints and escalation detection could never match a principal; it now projects the real edge endpoints (`outV().id()` / `inV().id()`)
  - `g.V().has('arn', principalArn)` lookups in both CIEM lambdas became id steps (`g.V(principalArn)`) since vertex ids are ARNs
  - OPERATIONAL.md gains a graph query profiling runbook (the top queries to `profile()` and what a healthy shape looks like) since Neptune is not reachable outside the VPC

- **Collector throughput and tag-completeness (B2 of the remediation plan)**:
  - Independent collection stages now run with bounded concurrency (`COLLECTION_STAGE_CONCURRENCY`, default 4, max 20) instead of strictly sequentially, so a pass costs roughly the slowest stage instead of the sum of every service; Security Hub still runs after the resource stages because its findings link to collected resource vertices, and results append in stage order so coverage and node ordering stay deterministic
  - Resource-group tag lookups drain every `GetResources` page and merge tag slices per ARN (`COLLECTION_RESOURCE_CONCURRENCY`, default 5): the previous code ignored `PaginationToken`, silently dropping tags that drive `data_classification`, `crown_jewel`, `env`, and `owner`, and therefore risk scoring
  - S3 bucket configuration runs as one `Promise.all` of the five per-bucket reads with bounded per-bucket concurrency instead of five sequential round trips per bucket
  - Network collection lists flow logs, VPC endpoints, NACLs, and route tables once per region and groups them by VPC in memory, replacing four paginated calls per VPC
  - `checkIsAdminRole` now runs only for roles that actually carry a cross-account trust (it reads attached and inline policies and was previously computed for every role)
  - The tag and collection-scope merges are a single pass over the node graph (the previous shape copied the whole graph twice and had a duplicated tag branch)
  - New `mapBounded` helper in `lambdas/shared` with its own jest project so shared-module tests run in CI (the existing `arrays.test.ts` was orphaned)

- **Batched graph mutations (B1 of the remediation plan)**:
  - `GraphRepository` chains many single-element upserts into one Gremlin traversal per chunk (`NEPTUNE_MUTATION_CHUNK`, default 25, max 200) instead of one round trip per node and per edge; a 4 MB batch previously cost tens of thousands of websocket round trips at concurrency 2 and could not finish inside the write timeout
  - Chunks split by element count and serialized size (512 KB) so a document-heavy vertex (IAM policy documents) cannot balloon one request; each chunk is retried on transient Neptune failures (ConcurrentModification / ConstraintViolation / MemoryLimitExceeded) before falling back to element-by-element isolation, which keeps the named-element error and preserves partial-progress semantics
  - The result count validates each chain (every single-element upsert yields exactly one traverser); edge chunks that return fewer traversers are isolated per element to identify skipped endpoints exactly as before
  - `invokeGraphWriter` now returns `skipped` from the graph-writer response (previously dropped, so collection reported zero skipped edges) and reuses one Lambda client per process instead of constructing one per batch

- **NetworkPolicy egress + S3 endpoint policy fix (A3 of the remediation plan)**:
  - `helm_values.networkPolicies.egressCidrs` now includes TCP 443 to the internet for every workload component, gated by `allow_public_https_egress` (default true): without it, enabling CNI network-policy enforcement would blackhole all AWS API access (DynamoDB, SQS, Secrets Manager, Cognito, S3, Athena, Macie) since only Neptune 8182 was allowed; once interface VPC endpoints exist for those services, set the variable to false and rely on VPC-CIDR egress
  - `dspm-scanner` restored to the NetworkPolicy component lists (lost in a merge)
  - The S3 gateway endpoint policy now covers `s3:GetBucketLocation` (needed for `followRegionRedirects`) and analyzer result uploads (`s3:PutObject` / `s3:AbortMultipartUpload` on the module-owned results bucket) — gateway endpoint policies always restrict, so the read-only policy would have broken CloudTrail analyzer result uploads
  - Terraform test coverage: egress limited to Neptune + HTTPS ports, and the endpoint policy constrained to Khalifa's S3 read and analyzer-results write actions

- **DSPM scanner ReDoS hardening (A2 of the remediation plan)**:
  - The credit-card pattern (lazy separator inside a bounded repetition) could backtrack exponentially on hostile object bytes like "1 1 1 1 ..." and pin the scanner CPU; replaced with a linear candidate scan plus bounded Luhn window validation
  - Objects are now read with a byte range (`bytes=0-262143`) so transfer is capped at the sample size, and the SQS event size is never trusted as the large-object guard: the authoritative size comes from the ranged response's `ContentRange` total
  - New hard classification budget `DSPM_CLASSIFY_BUDGET_MS` (default 30000 ms, max 600000): sampling stops when the deadline passes, capping CPU spent on untrusted content per scan

- **API guardrails (A1 of the remediation plan)**:
  - `helmet` security headers (CSP delegated to edge/UI), `compression`, and `x-powered-by` disabled
  - Per-identity rate limiting on every authenticated route (`express-rate-limit`, keyed by Cognito/Access identity with a shared unauthenticated bucket, 600/min default) with a stricter bucket on expensive endpoints (attack paths, resource graph, compliance report/drift, effective permissions, rightsizing; 60/min default); `RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_EXPENSIVE_PER_MINUTE` chart config to tune
  - Attack-path traversals bounded: global `dedup()` plus a 50-per-hop expansion cap and a 5s non-retried query budget; `/attack-paths/all` now requires Analyst
  - `maxPathLength` capped at 4 for Viewers (Analysts keep 10)
  - A verified account email now grants Viewer only; Analyst/Admin require an explicit Cognito group
  - Internal error details (`details: error.message`) no longer leaked in route error responses; `/trends/:metric` days now parses with strict bounds instead of `parseInt`

- **UI shell and visual system**: one application shell wraps every route with a skip-to-content link that moves focus to `<main>`, a primary navigation with `aria-current` on the active section and a mobile menu, and the signed-in identity from the API's verified `/session` (the UI no longer reads the spoofable `cf-access-authenticated-user-email` header). Global styles now ship a visible `:focus-visible` outline and honour `prefers-reduced-motion`. The three compliance pages that carried their own full-page shells, badge palettes, and framework labels use the shared `PageHeader`, `Card`, `Table`, badge, field, and `SummaryTile` primitives instead; framework labels live in one `lib/compliance.ts`. Solid severity and risk badges moved to darker tints because `yellow-500`, `orange-500`, and `blue-500` on white text failed WCAG AA; every text-on-tint pairing is declared in `TONES` and a unit test checks each against the Tailwind palette. Form controls are real labelled fields (`TextField`, `SelectField`). New jsdom tests cover the shell landmarks, skip-link focus, active and mobile navigation, and contrast.
- **Request, error, empty, and partial-data states**: `ApiError` carries a `kind` (`network`, `timeout`, `unauthenticated`, `unauthorized`, `not-found`, `unavailable`, `client`, `server`) and `describeError` turns it into copy; a failed `fetch` is a retryable network error. `useRequest` runs each page request independently with an `AbortController`, so a summary or count failure no longer hides a successful list, a filter or route change aborts the in-flight request, and a late response for an old filter is dropped. `useAsyncAction` gives searches, downloads, and issue status changes pending and failure state (the CSV download previously swallowed errors to the console). Shared `LoadingState` (`role="status"`), `ErrorState` (`role="alert"`, retry only when retrying can help, sign-in action for an expired Access session, no action for 403), `EmptyState`, and `NoMatchesState` (names the active filters and offers to clear them) replace per-page copies; App Router `loading.tsx` and `error.tsx` boundaries replace the class error boundary. Tests cover the hook's stale-response and abort behaviour, each error kind, and the Issues and Attack Path pages' partial-failure, no-match versus no-data, and stale-filter flows.
- **Athena for the CloudTrail analyzer**: `khalifa-data` creates the Glue database and `cloudtrail_logs` table (partition projection over `account_id` / `region` / `log_date`), an Athena workgroup with enforced SSE-KMS results in a module-owned bucket, and the analyzer role's Athena / Glue / trail-bucket / KMS statements when `cloudtrail_logs_bucket` is set; `helm_values.config` carries the database, workgroup, and results location. The seven never-supplied `athena_*` / `glue_resource_arns` / `cloudtrail_s3_arns` inputs are gone. Every analyzer query now bounds the `log_date` partition, so a run reads only its window instead of the whole trail. The trail bucket and key grants in the audit account are documented in OPERATIONAL.md and remain a prerequisite before unsuspending the CronJob.
- **DSPM scanner on EKS** (production S3 secret scanning; follows the cloudtrail-analyzer pattern):
  - New `dspm-scanner` runtime command runs the full scan against the in-cluster graph-writer over token-gated HTTP (`createHttpGraphWriter` moved to the shared module)
  - The scanner picks its graph-writer transport by environment: `GRAPH_WRITER_FUNCTION_NAME` (Lambda invoke, CDK) or `GRAPH_WRITER_URL` + `GRAPH_WRITER_TOKEN` (HTTP, EKS); the token must be at least 16 characters without outer whitespace
  - Helm CronJob (`templates/dspm-scanner.yaml`) with its own ServiceAccount, IRSA role, and NetworkPolicy egress to the graph-writer
  - `khalifa-data`: `dspm-scanner` IRSA role with read-only S3 (`s3:ListBucket`/`s3:GetObject`/`s3:ListAllMyBuckets`), Macie read (`ListFindings`/`GetFindings`/`DescribeBuckets`), and KMS decrypt via the existing data-plane CMK grant; optional S3 gateway endpoint (`private_route_table_ids`) with an endpoint policy restricted to S3 read actions
  - `dspmScanMode` / `macieEnabled` chart config and Terraform variables

- **DSPM scanner validated secret patterns and event-driven trigger** (Phase 3 of the S3 secret-scanning plan):
  - New validated patterns: GitHub tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`), Slack tokens (`xoxb-`/`xoxp-`/`xoxa-`/`xoxr-`/`xoxs-`), and Stripe live keys (`sk_live_`/`rk_live_`/`pk_live_`), all classified as `secret`
  - AWS access keys are now checksum-validated (base32 + CRC32) so placeholder keys like `AKIAIOSFODNN7EXAMPLE` no longer produce false positives
  - Opt-in event-driven scanning: `ENABLE_DSPM_EVENT_TRIGGER=true` deploys an SQS queue + a `sqsHandler` Lambda that scans individual objects on S3 events (near-real-time), in addition to the daily schedule
- **DSPM scanner Macie-primary routing** (Phase 2 of the S3 secret-scanning plan):
  - When Macie monitors a bucket (`automatedDiscoveryMonitoringStatus = MONITORED`), the scanner uses Macie's server-side findings only and never downloads object bytes
  - Buckets Macie does not cover fall back to the in-Lambda regex sampler (existing 50-object / 1 MB / 256 KB caps)
  - Macie-sourced findings are labeled `classifier: macie`; `hasCoverage` uses `DescribeBuckets` and fails closed (returns false on any error)
- **DSPM scanner network isolation** (Phase 1 of the S3 secret-scanning plan):
  - Optional VPC isolation for the DSPM scanner: set `SCANNER_VPC_ID` + `SCANNER_PRIVATE_SUBNET_IDS` + `SCANNER_AVAILABILITY_ZONES` (optionally `SCANNER_SECURITY_GROUP_ID`) in the CDK environment
  - When enabled, the scanner runs with no internet egress and reaches S3, Macie, Lambda, and CloudWatch Logs through interface endpoints only (`open: false`, so no broad VPC-CIDR ingress on the endpoints)
  - Off by default; without the inputs the stack synthesizes no VPC resources
- **DSPM scanner security hardening** (Phase 1 of the S3 secret-scanning plan):
  - Removed the `sample` field from `ClassificationMatch` so no partial secret value (e.g. `AKIA...`) is ever held in memory or logs; findings persist only counts and types
  - Added `skipped_kms` to `DataClassificationFinding` so KMS-encrypted objects are surfaced as a distinct signal instead of being silently counted as scanned
  - Fixed the Macie IAM grant to include `macie2:GetFindings` (previously only `ListFindings`, so the Macie path silently returned empty)
- **UI coverage for remaining API surfaces**: resource explorer, identity workspace, posture trends, integration status, Analyst/Admin issue suppress/reopen, and typed client/route tests.
- **Rule catalog on the issue page**: `GET /rules` and `GET /rules/:id` return name, description, owner, and severity hint so RULE-012 is "Secret Committed in S3 Object or Lambda Environment", not just an ID. Issue detail titles use the catalog name; scoring factors use the engine keys (`exposureContribution`, not invented blast-radius fields).
- **Posture trends explain the number**: human metric names, current/delta/peak, improving vs worsening, and a next step. Trend snapshots for public buckets / MFA / cross-account trusts now count the matching rule, not severity buckets.
- **Hub-and-spoke collector roles**: per-account `SecurityGraphCollectorRole` trusts org-collector and incremental-collector IRSA. No organization management StackSet. Spoke policy covers enhanced IAM posture, KMS rotation, secret resource policies, VPC flow logs, Config recorder/delivery status, GuardDuty, Security Hub, CloudTrail event selectors, and CloudWatch log-group reads.
- **Access-usage telemetry on EKS**: `cloudtrail-analyzer` runtime command, Helm CronJob, and IRSA role write CloudTrail usage into AccessAnalyzerCache. Athena/S3/Glue ARNs stay environment inputs.
- **Lower-cost posture extras**:
  - EC2 collection captures `MetadataOptions` (`metadata_http_tokens`, `metadata_http_endpoint`, `metadata_http_limit_hop`); new risk rule RULE-024 (medium): EC2 instance allowing IMDSv1 while holding an instance profile (SSRF credential-theft pattern)
  - KMS keys now carry `key_manager` and `rotation_enabled` (from `GetKeyRotationStatus`; asymmetric/invalid-state keys tolerated)
  - CloudTrail trails record `is_organization_trail`
  - Security groups carry `is_default` so the default-SG control can evaluate
  - Compliance controls 5.1, 5.2, 5.3, and CC6.1 now traverse the real collector graph (`SecurityGroupRule` + `PART_OF`) instead of the never-emitted `ALLOWS_INGRESS` edge, so they evaluate live data instead of always returning empty
  - The DSPM scanner also scans Lambda function environment variables (`ListFunctions` → in-memory regex classification; values never persisted, only aggregated findings) and links findings to `LambdaFunction` vertices via `CLASSIFIES`; RULE-012 now covers secrets committed in S3 objects and Lambda environment variables
- **Canary credential tripwires** (lessons-learned theme: continuous canary program):
  - CDK `enableCanaries` flag (`ENABLE_CANARIES=true` in the CDK environment) deploys two permission-less canary IAM users (`khalifa-canary-1/2`) with access keys stored in Secrets Manager and a `canary: true` tag
  - The daily analyzer runs a `CANARY_USED` anomaly query against `CANARY_PRINCIPAL_ARNS` (populated automatically by CDK); any CloudTrail activity from a canary key becomes a `CloudTrailAnomaly` vertex
  - New risk rule RULE-023 (critical, P0): canary credential used — an attacker found and tried a planted credential
  - The collector's tag extraction propagates the `canary` tag so canary users are visible in the graph
  - Canary ARNs are validated against an IAM-user ARN pattern before SQL interpolation; invalid configuration is rejected before any Athena query starts
- **CloudTrail anomaly signals** (lessons-learned theme: secrets read from residential IPs, root activity, no detection):
  - The daily analyzer now runs three anomaly queries alongside the usage profile: root-identity activity, Secrets Manager reads from source IPs first seen within 7 days for principals with a longer history, and AccessDenied bursts (20+ events per principal/IP)
  - Anomalies persist as `CloudTrailAnomaly` graph vertices (written via the graph-writer Lambda, scoped `cloudtrail-anomalies` with per-run reconcile tombstoning so stale anomalies retire)
  - New risk rules RULE-020 (root identity activity, high), RULE-021 (secrets read from a previously unseen source IP, critical), RULE-022 (AccessDenied spike, medium)
  - CDK wires the analyzer to the graph writer (`GRAPH_WRITER_FUNCTION_NAME` + `lambda:InvokeFunction`); without the env var the analyzer keeps its previous behavior and skips anomalies
- **EKS endpoint exposure** (lessons-learned theme: all clusters open to 0.0.0.0/0):
  - EKS collection now captures `resourcesVpcConfig` per cluster: `endpoint_public_access`, `endpoint_private_access`, `public_access_cidrs`, `endpoint_world_open`, and `vpc_id`
  - New risk rule RULE-019 (critical, P0): EKS cluster with a public API endpoint reachable from any CIDR; `public_access_cidrs` distinguishes allowlisted endpoints from world-open ones in evidence
- **Detection-signal ingestion** (lessons-learned theme: no detection layer):
  - New `guardduty` collector stage: `GuardDutyDetector` vertices per region with `status`, publishing frequency, and per-feature booleans (`eks_audit_logs`, `s3_data_events`, `ebs_malware_protection`, runtime monitoring, and more); regions without a detector get a synthetic `MISSING` vertex so absence is visible in the graph
  - New `securityhub` collector stage: `SecurityHub` hub vertex (`enabled: true`) and active `SecurityHubFinding` vertices (severity, record state, workflow state, resource reference) with `HAS_FINDING` edges; findings link to resource nodes via `DETECTS_ON` when the resource was collected in the same pass, capped at 500 findings per account-region
  - Activates previously dormant compliance controls 4.1 (GuardDuty enabled) and 4.2 (Security Hub enabled)
  - New risk rules RULE-017 (GuardDuty disabled or missing in a collected region) and RULE-018 (critical/high Security Hub finding on an internet-exposed resource)
- **Wildcard secret-access detection** (lessons-learned theme: `GetSecretValue` on `*`):
  - Every `IamPolicyStatement` vertex now carries `grants_secret_read`, `secret_grant_scope` (`wildcard`/`scoped`/`not_resource`/`none`), and `has_cross_account_principal`, derived at collection time with IAM action-pattern matching
  - Secrets Manager resource policies are collected (`GetResourcePolicy`) as `IamPolicyDocument`/`IamPolicyStatement` vertices with `HAS_RESOURCE_POLICY` edges, so cross-account and public secret grants enter the graph
  - New risk rule RULE-016: wildcard `GetSecretValue`/`ListSecrets` grants attached to users, roles, or groups (the credential-exfiltration pattern)
  - RULE-010 extended: also fires on secret resource policies granting wildcard resources or cross-account principals
- **IAM credential posture collection** (two new global collector stages):
  - `iam-access-keys` — `AccessKey` vertices per IAM user (`status`, `created_date`, `key_age_days`, `last_used_date`, `last_used_days_ago`, `last_used_service/region`) with `HAS_ACCESS_KEY` edges; per-user `mfa_enabled`/`password_enabled` (via `ListMFADevices`/`GetLoginProfile`) and `likely_workload_identity_candidate`; root posture from `GetAccountSummary` (`mfa_enabled`, `access_key_present`, synthetic root key node)
  - `iam-credential-report` — `GetCredentialReport` CSV parse → `IamCredentialReport` summary node and per-user `password_last_used` patches; requests generation on first run
  - Activates previously dormant compliance controls 1.4, 1.5, 1.10, 1.11, 1.7 (CIS), CC6.1 (SOC 2), A.9.2 (ISO)
- Risk rules RULE-013 (active access key older than 90 days), RULE-014 (access key unused 90+ days), RULE-015 (console access without MFA)

### Changed

- **Risk engine moved to `packages/risk-engine`** (workspace member named `@khalifa/risk-engine`). Both `api-service` and the rule-runner CronJob now import from this shared package, eliminating the duplicate-types problem.
- **Collector now produces what the rules query for:**
  - Tag ingestion via `ResourceGroupsTaggingAPI` — `env`, `data_classification`, `crown_jewel`, `owner`, `business_unit` propagate to every vertex.
  - Internet-exposure derivation — sets `is_internet_exposed` based on public IP, world-open SGs, internet-facing LBs, public subnets in IGW-attached VPCs.
  - New synthetic `Internet` vertex (id: `arn:aws:khalifa:global:internet`) with `EXPOSES` edges to IGWs and internet-facing LBs.
  - SecurityGroup, SecurityGroupRule, InternetGateway, NATGateway, Subnet, LoadBalancer, EcrRepository, ContainerImage collection.
  - Cross-account trust analysis: ExternalAccount vertices + `TRUSTS` edges for IAM roles.
  - Region parameterized via `process.env.AWS_REGION` throughout (was hardcoded `us-east-1`).
- **API service compliance route rewritten** — was returning hard-coded mock data, now calls the real `ComplianceEngine` against Neptune + DynamoDB.
- **Gremlin queries parameterized** — every user-supplied value (label, ARN, fromSelector, toSelector) now goes through Gremlin bindings. New `validateGremlinSelectors` middleware rejects injection attempts.
- **API service now has JWT verification + RBAC** — every route (except `/health`) requires a valid Cognito bearer token; Viewer/Analyst/Admin role gates enforced.

### Changed

- **Runtime secrets out of Lambda environment variables (D2 part 2)**:
  - `COLLECTOR_EXTERNAL_ID` is no longer a Lambda environment variable. The CDK stack creates a `khalifa/runtime` secret (generated, as the Terraform module already does) and passes only its ARN (`COLLECTOR_EXTERNAL_ID_SECRET_ARN`); the collectors resolve the value from Secrets Manager, falling back to the environment so the container runtime that receives it via External Secrets keeps working
  - The IAM `sts:ExternalId` condition refers to the secret through a CloudFormation dynamic reference, so the value never appears in the template. The reference must be a literal string: interpolating a token made CDK emit an `Fn::Join`, which CloudFormation does _not_ treat as a dynamic reference and would have passed the literal braces as the external ID. Both roles declare a dependency on the secret so the policy is not created before the secret has a value
  - Dropped the legacy Helm `collection.externalId` and `graphWriter.token` values and the `collection-secret.yaml` template. The chart now requires `externalSecrets.targetName`, which is already how the EKS deployment gets `COLLECTOR_EXTERNAL_ID` and `GRAPH_WRITER_TOKEN` (the validation script asserts this contract)
  - `incremental-collector` declares `@aws-sdk/client-secrets-manager`, which the shared credential resolver now uses

- **Deletion protection for the Terraform DynamoDB tables (closes the gap left by D2 part 1)**: all six tables now set `deletion_protection_enabled`. The module previously had no deletion protection, and the plan's note that "Terraform already does this" was not accurate, so the earlier D2 change only hardened the CDK tables, which production does not use. The module test now asserts deletion protection and point-in-time recovery on every table.
- Note: the module already declares `point_in_time_recovery { enabled = true }`, but the deployed `khalifa-*` tables report PITR disabled, so an apply is still required to reconcile that drift.

- **Data protection and DSPM read scoping (D2 of the remediation plan, part 1)**:
  - Every CDK DynamoDB table now has point-in-time recovery and deletion protection, matching the Terraform module. Previously a stack operation or a bad delete could destroy posture history
  - The DSPM scanner's `s3:GetObject` is scoped to an approved bucket allowlist (`DSPM_BUCKET_ALLOWLIST` / `dspm_bucket_allowlist`) instead of `arn:aws:s3:::*/*`. The scanner's own `dspm-scan` tag gate remains as defence in depth, but it is the allowlist that bounds what object reads can reach. Bucket tags cannot do this: S3 objects are not matched by `aws:ResourceTag`, and the opt-in tag lives on the bucket. `s3:ListAllMyBuckets` is split out because it cannot be resource-scoped. An empty allowlist grants no object read at all (bucket-level listing remains), so content scanning requires configuring the allowlist; it never falls back to every bucket
  - Removed the CDK Neptune auth secret. It became unreferenced when the CIEM lambdas moved to SigV4 (D1) and nothing could read it
  - The CDK tables are now encrypted with a customer-managed KMS key with rotation enabled, instead of the AWS-owned default. Because DynamoDB requires the calling principal to hold `kms:Decrypt`/`GenerateDataKey`, and `grantReadWriteData` does not add them, the key is granted explicitly to every table consumer (least-privilege-sweep, cloudtrail-analyzer, risk-engine, compliance-engine)

- Reusable `khalifa-data` Terraform module for Neptune, DynamoDB, SQS, Cognito, secrets, and IRSA
- Customer-managed KMS key in `khalifa-data` for DynamoDB, SQS, SNS, Secrets Manager, Neptune, and Neptune audit logs (rotation on; IRSA decrypt)
- Helm workloads for organization collection, incremental collection, graph-writer, and compliance
- `packages/risk-engine` workspace package
- `packages/risk-engine/src/compliance-engine.ts` — real `DynamoDBEvidenceStore` + `DynamoDBReportStore` + `InMemoryReportStore`
- `lambdas/collector/src/` — modular collectors (tags, network, load-balancers, containers, cross-account, exposure)
- `api-service/src/middleware/auth.ts` — Cognito OIDC JWT verification via `jose`
- `api-service/src/middleware/rbac.ts` — Admin/Analyst/Viewer roles from Cognito groups
- `api-service/src/middleware/gremlin-validator.ts` — query-param allowlist
- `api-service/src/services/compliance-service.ts` — wires Neptune + DynamoDB to ComplianceEngine
- `ComplianceReports` + `ComplianceEvidence` DynamoDB tables (CDK)
- `accountIds: string[]` CDK input on `SecurityGraphIngestionStackProps`
- Reusable Helm chart and Terraform wrapper for existing EKS environments
- Versioned deployment artifacts and install/upgrade/rollback validation
- Root `jest.config.js` (projects-based) replaces per-package configs
- 34 new tests across collector, api-service middleware, and ComplianceService

### Security

- Fixed Gremlin string-injection vulnerabilities in attack-paths and resources routes
- API endpoints no longer accept unauthenticated requests
- Split collector ExternalId and graph-writer token into separate Kubernetes Secrets
- HTTP `/mutations` refuses `reconcile` so a stolen bearer token cannot mass-tombstone inventory
- Collector NetworkPolicy egress uses the graph-writer Service port

### Fixed

- `findAllAttackPaths` was querying `'isInternetExposed'` (property never set) — now correctly queries `'is_internet_exposed'`

## [1.0.0] - Initial release

- Lambda-based collector for 25+ AWS services
- Neptune-backed security graph
- 10 Gremlin-based risk rules
- 124 controls across CIS/SOC2/ISO27001 compliance frameworks
- Next.js UI with issues, attack-paths, compliance pages
- CDK infrastructure for Lambda + EKS deployments
