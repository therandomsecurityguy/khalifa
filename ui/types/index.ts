export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type IssueStatus = 'open' | 'resolved' | 'suppressed';

export interface Issue {
  id: string;
  ruleId: string;
  resourcesInvolved: ResourceInvolved[];
  pathSummary: PathSegment[];
  riskScore: number;
  severity: Severity;
  status: IssueStatus;
  createdAt: string;
  updatedAt: string;
  owningTeam: string;
  remediationHint: string;
  metadata: Record<string, unknown>;
  resolvedAt?: string;
  resolvedReason?: string;
  suppression?: Suppression;
  statusHistory?: StatusChange[];
  /** Open issues only: age against the severity's risk window, computed on read. */
  slo?: IssueSlo;
  assignee?: IssueAssignee;
  comments?: IssueComment[];
}

export interface IssueAssignee {
  email: string;
  assignedBy: string;
  assignedAt: string;
}

export interface IssueComment {
  id: string;
  author: string;
  at: string;
  body: string;
}

export interface IssueSlo {
  windowDays: number;
  ageDays: number;
  burn: number;
  state: 'ok' | 'burning' | 'breached';
  breachInDays: number;
}

export interface StatusChange {
  from: IssueStatus;
  to: IssueStatus;
  at: string;
  by: string;
  reason: string;
}

export interface Suppression {
  by: string;
  at: string;
  reason: string;
  until: string;
  severity: Severity;
}

export interface ResourceInvolved {
  resourceId: string;
  resourceType: string;
  resourceName?: string;
  accountId?: string;
  region?: string;
}

export interface PathSegment {
  from: string;
  to: string;
  edgeType: string;
  label?: string;
}

export interface IssueListResponse {
  items: Issue[];
  nextToken?: string;
  totalCount: number;
}

export interface GraphVertex {
  id: string;
  label: string;
  properties: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  label: string;
  from: string;
  to: string;
  properties?: Record<string, unknown>;
}

export type AttackPathEntry = { kind: 'internet' } | { kind: 'trust'; principals: GraphVertex[] };

export interface IssueDetail extends Issue {
  attackPath: {
    nodes: GraphVertex[];
    edges: GraphEdge[];
    entry?: AttackPathEntry;
  };
  // Involved resources off the drawn path, as currently in the graph.
  involvedResources?: GraphVertex[];
  // Curated per-rule snippets rendered from this issue's resources; advisory.
  remediation?: IssueRemediation;
}

export interface IssueRemediationSnippet {
  id: string;
  label: string;
  language: 'bash' | 'hcl';
  body: string;
}

export interface IssueRemediation {
  note: string;
  snippets: IssueRemediationSnippet[];
}

export interface IssueFilters {
  severity?: Severity[];
  team?: string[];
  status?: IssueStatus[];
  limit?: number;
  nextToken?: string;
}

export type SeverityStatusCounts = Record<Severity, Record<IssueStatus, number>>;

export interface IssueStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  byTeam: Record<string, number>;
  byRule: Record<string, number>;
}

export interface IamPolicyStatement {
  sid?: string;
  effect: 'Allow' | 'Deny';
  actions: string[];
  resources: string[];
}

export interface LeastPrivilegeFinding {
  accountId: string;
  principalArn: string;
  principalType: 'role' | 'user';
  allowedActionCount: number;
  removedActionCount: number;
  keptActionCount: number;
  removedActions: string[];
  keptActions: string[];
  recommendedPolicy: IamPolicyStatement[];
  riskLevel: 'low' | 'medium' | 'high';
  confidence: number;
  isAdmin: boolean;
  blastRadius: number;
  lastSweptAt: string;
}

export interface LeastPrivilegeListResponse {
  items: LeastPrivilegeFinding[];
  nextToken?: string;
  totalCount: number;
}

export interface LeastPrivilegeSummary {
  accountsSwept: number;
  principalsSwept: number;
  byRiskLevel: Record<'low' | 'medium' | 'high', number>;
  totalRemovedActions: number;
}

export interface Session {
  email: string | null;
  role: 'Admin' | 'Analyst' | 'Viewer' | null;
  canManageIssues: boolean;
}

export interface AccessMember {
  username: string;
  email: string | null;
  status: string;
  enabled: boolean;
}

export interface AccessAssignment {
  group: string;
  role: 'Admin' | 'Analyst' | 'Viewer';
  members: AccessMember[];
  membersTruncated: boolean;
}

export interface AccessResponse {
  assignments: AccessAssignment[];
  defaultRole: 'Admin' | 'Analyst' | 'Viewer';
  /** Empty when the deployment trusts any domain the Access policy vouches for. */
  domain: string;
  /** True when Cognito is not wired or its member read failed; the group model is still returned. */
  membersUnavailable: boolean;
}

export interface ResourceLabelCount {
  label: string;
  count: number;
}

export interface ResourceSearchResponse {
  label: string;
  resources: GraphVertex[];
  nextToken?: string;
}

export interface ResourceDetail {
  resource: GraphVertex;
  neighbors: GraphVertex[];
  edges: GraphEdge[];
  issues: Issue[];
}

export type AttackPathStart = 'any' | 'internet' | 'outside' | 'resource';
export type AttackPathTarget = 'restricted' | 'crown' | 'secrets' | 'admin' | 'resource';

export interface AttackPathSearchParams {
  from: AttackPathStart;
  to: AttackPathTarget;
  fromResource?: string;
  toResource?: string;
  account?: string;
  maxPathLength?: number;
}

export interface PathLikelihoodFactors {
  exposure: number;
  privilege: number;
  exploitability: number;
  reachability: number;
  /** Freshness tempering (1 fresh/unknown, 0.8 aging, 0.5 stale); absent on old issues. */
  coverage?: number;
}

export type CoverageLevel = 'fresh' | 'aging' | 'stale' | 'unknown';

export interface CoverageStatement {
  level: CoverageLevel;
  latestSuccessAt?: string;
  ageHours?: number;
  note: string;
}

// The detection-ingress statement every ingress-consuming surface shows:
// whether ingress is on, which sources feed it, and how recent its last event
// was. An absent heartbeat means off — the notes state the scheduled-cadence
// fallback explicitly.
export interface IngressStatement {
  enabled: boolean;
  sources: string[];
  lastEventAt: string | null;
  lagSeconds: number | null;
  note: string;
}

export interface ObservedEndpoint {
  address: string;
  bytes?: number;
  flows?: number;
  lastSeen?: string;
}

export interface ObservedTrafficCitation {
  /** 1-based hop number: the edge that arrives at this vertex. */
  hop: number;
  vertexId: string;
  endpoints: ObservedEndpoint[];
}

export interface ScoredPath {
  nodes: GraphVertex[];
  edges: GraphEdge[];
  score: number;
  severity: Severity;
  /** Explainable 0..1 path likelihood (product of the factors). */
  likelihood: number;
  likelihoodFactors: PathLikelihoodFactors;
  /** Hops whose target workload actually saw accepted traffic (flow logs). */
  observedTraffic?: ObservedTrafficCitation[];
}

export interface AttackPathSimulationEdge {
  id: string;
  label: string;
  from: string;
  to: string;
  /** Matched paths that traverse this edge. */
  pathsUsing: number;
  /** Matched paths the rule would still return without the edge. */
  remainingPaths: number;
  /** Likelihood of the worst path the edge clears, 0..1. */
  worstLikelihood: number;
}

export interface AttackPathSimulationResponse {
  ruleId: string;
  ruleName: string;
  totalPaths: number;
  truncated: boolean;
  edges: AttackPathSimulationEdge[];
  coverage: CoverageStatement;
  ingress: IngressStatement;
}

export interface AttackPathSearchResponse {
  from: AttackPathStart;
  to: AttackPathTarget;
  maxPathLength: number;
  coverage: CoverageStatement;
  ingress: IngressStatement;
  paths: ScoredPath[];
  entries: Record<string, AttackPathEntry>;
  truncated: boolean;
}

export interface ServiceCoverage {
  service: string;
  region: string;
  status: string;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  error: string | null;
  failureType: string | null;
  nodes: number | null;
}

export type DetectionState = 'on' | 'truncated' | 'off' | 'missing' | 'unknown';

export interface DetectionCoverage {
  securityHub: DetectionState;
  guardDuty: DetectionState;
  config: DetectionState;
  accessAnalyzer: DetectionState;
}

export interface JobOutput {
  id: string;
  name: string;
  everyHours: number;
  lastOutputAt: string | null;
  produced: string;
  quietWhenClean: boolean;
}

export interface AccountCoverage {
  id: string;
  name: string;
  resources: number | null;
  prod: number;
  collectedAt: string | null;
  status: 'ok' | 'failing' | 'not-collected';
  services: ServiceCoverage[];
  detection: DetectionCoverage;
}

export interface AccountSummary {
  id: string;
  name: string;
}

export interface ResourceGraph {
  nodes: GraphVertex[];
  edges: GraphEdge[];
}

export type AiInventoryType =
  'agents' | 'knowledgeBases' | 'guardrails' | 'models' | 'endpoints' | 'notebooks' | 'domains';

export interface AiInventoryItem {
  id: string;
  arn: string;
  name: string | null;
  status: string | null;
  account_id: string | null;
  region: string | null;
  platform: string | null;
  role_arn: string | null;
  // Curated per-type facts; scalars only.
  facts: Record<string, string | number | boolean>;
}

export interface AiInventorySection {
  type: AiInventoryType;
  label: string;
  // Null when the grouped count query failed; items are still served.
  count: number | null;
  items: AiInventoryItem[];
  truncated: boolean;
}

export interface ShadowAiAnomaly {
  arn: string;
  principalArn: string;
  accountId: string;
  sourceIp: string;
  eventCount: number | null;
  firstSeen: string;
  lastSeen: string;
  detail: string;
  observedAt: string;
}

export interface ShadowAiResponse {
  anomalies: ShadowAiAnomaly[];
  coverage: {
    plane: string;
    windowDays: number;
    detail: string;
    lastAnomalyObservedAt: string | null;
    freshness: 'fresh' | 'aging' | 'stale' | 'unknown';
  };
  ingress: IngressStatement;
}

export interface InvocationAnomaly {
  arn: string;
  anomalyType: string;
  principalArn: string;
  accountId: string;
  eventCount: number | null;
  firstSeen: string;
  lastSeen: string;
  detail: string;
  baselineMean: number | null;
  baselineDays: number | null;
  deviation: number | null;
  observedAt: string;
}

export interface InvocationAnomaliesResponse {
  anomalies: InvocationAnomaly[];
  coverage: {
    source: string;
    windowDays: number;
    baselineDays: number;
    detail: string;
    lastAnomalyObservedAt: string | null;
    freshness: 'fresh' | 'aging' | 'stale' | 'unknown';
  };
}

// The trust-center side of the compliance pages (GET /compliance/reconciliation/status).
export type PublishedStatus = 'PASS' | 'FAIL' | 'EXCEPTION';

export type TrustCenterState =
  PublishedStatus | 'NOT_PUBLISHABLE' | 'NO_RESULT' | 'MANUAL' | 'NOT_EVALUATED' | 'NOT_APPLICABLE';

export type PublishBlock =
  'NOT_ALLOWLISTED' | 'NO_SECURITY_HUB_RESULT' | 'SECURITY_HUB_NO_DATA' | 'NOT_STABLE_LONG_ENOUGH';

export interface FailingAccount {
  accountId: string;
  regions: string[];
  findings: number;
}

export interface TrustCenterControl {
  id: string;
  source: 'CIS' | 'BASELINE';
  title: string;
  state: TrustCenterState;
  currentStatus?: PublishedStatus | null;
  khalifaStatus?: string | null;
  disagreements?: number;
  blockedBy?: PublishBlock[];
  stableDays?: number;
  failing?: FailingAccount[];
  exceptionIds?: string[];
}

export interface TrustCenterRequirement {
  framework: 'SOC2' | 'ISO27001';
  requirement: string;
  title: string;
  section: string;
  status: PublishedStatus | 'BLOCKED';
  controls: TrustCenterControl[];
}

export interface ComplianceExceptionStatus {
  id: string;
  control: string;
  requirement: string;
  resource: string;
  owner: string;
  expiresOn: string;
  state: 'ACTIVE' | 'EXPIRING_SOON' | 'EXPIRED' | 'UNUSED';
  matchedFindings: number;
}

export interface ComplianceRegression {
  requirement: string;
  control: string;
  accountId: string;
  region: string;
  resourceId: string | null;
  reason: 'NEW_FAILURE' | 'EXCEPTION_EXPIRED';
}

export interface TrustCenterStatus {
  status: 'OK' | 'STALE' | 'MISSING';
  generatedAt: string | null;
  baselineAvailable: boolean;
  cis: TrustCenterControl[];
  requirements: TrustCenterRequirement[];
  exceptions: ComplianceExceptionStatus[];
  regressionBaseline: string | null;
  regressionCount: number;
  regressions: ComplianceRegression[];
  newlyFailing: string[];
}

export type AiUseCaseStatus = 'draft' | 'approved' | 'retired';
export type AiAssessmentStatus = 'draft' | 'approved' | 'rejected';
export type AiRiskTier = 'low' | 'medium' | 'high';

export interface AiAssessment {
  status: AiAssessmentStatus;
  riskTier: AiRiskTier;
  owner: string;
  humanOversight: string;
  impacts: string;
  notes: string;
  reviewedAt: string | null;
  updatedAt: string;
  updatedBy: string;
}

export interface AiUseCase {
  id: string;
  name: string;
  description: string;
  owner: string;
  status: AiUseCaseStatus;
  assets: string[];
  dataClasses: string[];
  assessment: AiAssessment | null;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
}

export interface UnregisteredAiAsset {
  arn: string;
  type: string;
  label: string;
  name: string | null;
  account_id: string | null;
  region: string | null;
}

export interface AiUseCaseCoverage {
  useCaseCount: number;
  registeredAssets: number;
  unregistered: UnregisteredAiAsset[];
  missing: Array<{ arn: string; useCaseId: string }>;
  truncated: boolean;
}

export type RiskCategory = 'security' | 'compliance' | 'privacy' | 'operational' | 'ai';
export type RiskStatus = 'open' | 'monitoring' | 'accepted' | 'closed';
export type RiskTreatment = 'mitigate' | 'accept' | 'transfer' | 'avoid';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface RiskRating {
  likelihood: number;
  impact: number;
}

export interface RiskRegisterEntry {
  id: string;
  title: string;
  description: string;
  category: RiskCategory;
  owner: string;
  status: RiskStatus;
  inherent: RiskRating;
  residual: RiskRating | null;
  treatment: RiskTreatment;
  acceptanceExpiry: string | null;
  reviewCadenceDays: number;
  lastReviewedAt: string | null;
  linkedIssueIds: string[];
  linkedControls: string[];
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
  inherentScore: number;
  inherentLevel: RiskLevel;
  residualScore: number | null;
  residualLevel: RiskLevel | null;
  nextReviewAt: string | null;
}

export type VendorCategory = 'cloud' | 'ai' | 'security' | 'saas' | 'infrastructure' | 'other';
export type VendorStatus = 'active' | 'under-review' | 'terminated';

export interface VendorRegisterEntry {
  id: string;
  name: string;
  category: VendorCategory;
  purpose: string;
  location: string;
  dpaUrl: string | null;
  dataClasses: string[];
  owner: string;
  status: VendorStatus;
  subprocessor: boolean;
  renewalAt: string | null;
  reviewCadenceDays: number;
  lastReviewedAt: string | null;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
  nextReviewAt: string | null;
}

export type AccessReviewStatus = 'draft' | 'active' | 'completed';
export type ReviewDecisionKind = 'approve' | 'revoke' | 'abstain';

export interface ReviewDecision {
  principalArn: string;
  decision: ReviewDecisionKind;
  note: string;
  decidedBy: string;
  decidedAt: string;
}

export interface ReviewSnapshotEntry {
  principalArn: string;
  exists: boolean;
  label: string;
  isAdmin: boolean | null;
}

export interface ReviewSummary {
  generatedAt: string;
  generatedBy: string;
  decisions: { approve: number; revoke: number; abstain: number; pending: number };
  snapshotted: number;
}

export interface AccessReviewEntry {
  id: string;
  name: string;
  description: string;
  status: AccessReviewStatus;
  dueAt: string | null;
  principals: string[];
  decisions: ReviewDecision[];
  snapshot: ReviewSnapshotEntry[] | null;
  summary: ReviewSummary | null;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
  decided: number;
  pending: number;
}

export type ResponseAction =
  | 'notify-owners'
  | 'draft-remediation-pr'
  | 'deactivate-iam-access-key'
  | 'revoke-role-sessions'
  | 'remove-security-group-ingress'
  | 'apply-s3-public-access-block';

export type ResponseProposalStatus =
  'proposed' | 'approved' | 'denied' | 'expired' | 'executing' | 'succeeded' | 'failed';

export interface ProposalTarget {
  accountId: string;
  resourceArn: string;
  params: Record<string, string>;
}

export interface ProposalStatusEntry {
  status: ResponseProposalStatus;
  at: string;
  by: string;
  note: string;
}

// The executor's graph pre-check (verify mode); advisory — execution
// re-verifies against live AWS before acting.
export interface ProposalVerification {
  outcome: 'ready' | 'blocked';
  reasons: string[];
  source: string;
  checkedAt: string;
}

// The executor's execution record: what was attempted and the live state
// before/after; verified 'unavailable' marks mutation-acknowledged-but-unread.
export interface ProposalExecutionResult {
  accountId?: string;
  resourceArn?: string;
  accessKeyId?: string;
  userName?: string;
  statusBefore?: string;
  statusAfter?: string;
  verified?: boolean | 'unavailable';
  lastUsedAt?: string;
  lastUsedService?: string;
  lastUsedRegion?: string;
  reason?: string;
  finishedAt?: string;
}

export interface ResponseProposal {
  id: string;
  action: ResponseAction;
  target: ProposalTarget;
  ruleId: string | null;
  issueId: string | null;
  reason: string;
  status: ResponseProposalStatus;
  requestedBy: string;
  requestedAt: string;
  expiresAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  statusHistory: ProposalStatusEntry[];
  verifiedAt: string | null;
  verification: ProposalVerification | null;
  executedAt: string | null;
  result: ProposalExecutionResult | null;
  rollbackNote: string | null;
}

export interface AiAgentDetail {
  agent: GraphVertex;
  role: GraphVertex | null;
  knowledgeBases: GraphVertex[];
  guardrail: GraphVertex | null;
  tools: GraphVertex[];
  model: GraphVertex | null;
  issues: Issue[];
}

export interface ConditionalGrant {
  action: string;
  resource: string;
  conditions: Record<string, unknown>;
}

export interface EffectivePermissions {
  principal: string;
  allowedActions: string[];
  deniedActions: string[];
  conditionalGrants: ConditionalGrant[];
  policiesEvaluated: string[];
  isAdmin: boolean;
  blastRadius: number;
  evaluatedAt: string;
}

export interface EscalationPath {
  id: string;
  sourceArn: string;
  targetArn: string;
  path: PathSegment[];
  pathLength: number;
  riskLevel: Severity;
  escalationType: string;
  conditions: Record<string, unknown>;
  detectedAt: string;
}

export interface ServiceActions {
  service: string;
  actions: string[];
}

export interface UnusedPermissions {
  principalArn: string;
  unusedActions: ServiceActions[];
  usedActions: ServiceActions[];
  lastAnalyzed: string;
}

export interface RightsizingRecommendation {
  principalArn: string;
  currentPolicy: IamPolicyStatement[];
  recommendedPolicy: IamPolicyStatement[];
  removedActions: string[];
  keptActions: string[];
  riskLevel: 'low' | 'medium' | 'high';
  confidence: number;
}

export interface TrendPoint {
  date: string;
  value: number;
  accountIds?: string[];
  recordedAt?: string;
  bySeverity?: Record<'critical' | 'high' | 'medium' | 'low', number>;
}

export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface AttackScenarioStep {
  ruleId: string;
  ruleName: string;
  description: string;
}

export interface AttackScenarioDetail {
  id: string;
  name: string;
  description: string;
  techniques: AttackTechnique[];
  steps: AttackScenarioStep[];
}

export interface ScenarioStepRunResult {
  ruleId: string;
  description: string;
  matchedPaths: number;
  resources: string[];
  truncated: boolean;
  error?: string;
}

export interface AttackScenarioRunResponse {
  scenarioId: string;
  name: string;
  matchedSteps: number;
  totalSteps: number;
  steps: ScenarioStepRunResult[];
  coverage: CoverageStatement;
  ingress: IngressStatement;
}

export interface RuleQualityItem {
  ruleId: string;
  name: string;
  ownerTeam: string;
  severityHint: Severity | null;
  enabled: boolean;
  autoTicket: boolean;
  /** True when the latest stored snapshot rates the rule noisy, holding its auto-ticketing. */
  autoTicketGated: boolean;
  inCatalogue: boolean;
  open: number;
  suppressed: number;
  resolved: number;
  handled: number;
  dismissalRate: number | null;
  corroborated?: number;
  labeled?: number;
  corroborationRate: number | null;
  verdict: 'insufficient-data' | 'reliable' | 'mixed' | 'noisy';
}

export interface RuleQualityResponse {
  rules: RuleQualityItem[];
  thresholds: { minHandled: number; reliableDismissalRate: number; noisyDismissalRate: number };
  generatedAt: string;
}

export interface TrendForecastProjection {
  days: number;
  date: string;
  value: number;
  lower: number;
  upper: number;
}

export interface TrendForecast {
  basisDays: number;
  slopePerDay: number;
  confidence: 'high' | 'medium' | 'low';
  projected: TrendForecastProjection[];
  /** Present when the series itself lowered the confidence. */
  note?: string;
}

export interface TrendSeries {
  metric: string;
  points: TrendPoint[];
  forecast?: TrendForecast;
}

export interface IntegrationsStatus {
  configuredSinks: string[];
  health: Record<string, boolean>;
}

export interface IssueLifecycleResponse {
  id: string;
  status: IssueStatus;
  reason?: string;
  expiresAt?: string;
}

export interface CatalogRule {
  id: string;
  name: string;
  description: string;
  severityHint: Severity;
  ownerTeam: string;
  enabled: boolean;
}

// Metadata only: the API never returns a secret's description, tags, key ARN
// or policy text, and Khalifa never collects its value.
export interface SecretSharing {
  scope: 'account' | 'collected' | 'org' | 'outside';
  accounts: number;
}

export interface SecretInventoryItem {
  id: string;
  // ssm-plaintext: a String parameter whose name looks like a credential.
  kind: 'secrets-manager' | 'ssm-parameter' | 'ssm-plaintext';
  name: string;
  accountId: string;
  region: string;
  encryption: 'aws-managed' | 'customer-managed' | 'none';
  // From the resource's tags; null when untagged.
  env: string | null;
  owner: string | null;
  rotationEnabled: boolean | null;
  // A version stuck AWSPENDING without AWSCURRENT; later rotations keep failing.
  rotationPending: boolean;
  lastRotated: string | null;
  // Null before the collector recorded dates; lastAccessed is null when never read.
  createdAt: string | null;
  lastAccessed: string | null;
  lastModified: string | null;
  collectionRestricted: boolean;
  sharing: SecretSharing | null;
  // Filled in on the page from the reader counts: undefined while they load,
  // null when not evaluated (parameters, or an account that could not be read).
  readers?: SecretReaderCount | null;
  issues: Array<{
    id: string;
    ruleId: string;
    severity: Severity;
    title: string;
    openedAt: string;
  }>;
}

// Data security: data types and counts only; matched values are never returned.
export type DataCategory = 'secrets' | 'prompts' | 'ai' | 'pci' | 'financial' | 'pii' | 'phi';
export type DataFramework = 'PCI DSS' | 'GDPR' | 'CCPA' | 'GLBA' | 'HIPAA';
export type DataClassification = 'public' | 'internal' | 'restricted' | 'secret';

export interface DataSecurityFinding {
  dataTypes: string[];
  secretCount: number;
  sampleSize: number;
  skippedKms: number;
  confidence: number;
  classification: DataClassification | null;
  engine: 'macie' | 'regex' | null;
  scannedAt: string | null;
}

export interface DataSecurityAsset {
  id: string;
  type: string;
  name: string;
  accountId: string;
  env: string | null;
  isPublic: boolean | null;
  encrypted: boolean | null;
  tagClassification: DataClassification | null;
  finding: DataSecurityFinding | null;
  scannedBy: DataScanEngine | null;
}

export type DataScanEngine = 'macie' | 'regex' | 'none' | 'failed';

export type DataScanErrorType =
  'throttled' | 'access-denied' | 'not-found' | 'invalid-request' | 'other';

export interface DataScanCoverageItem {
  id: string;
  name: string;
  accountId: string;
  errorType?: DataScanErrorType;
}

export interface DataScanCoverageGroup {
  count: number;
  items: DataScanCoverageItem[];
}

export interface DataScanCoverage {
  // Buckets on the latest scan, by how each was covered.
  total: number;
  counts: Record<DataScanEngine, number>;
  checkedAt: string | null;
  macie: { scanned: DataScanCoverageGroup; failed: DataScanCoverageGroup };
  regex: {
    scanned: DataScanCoverageGroup;
    failed: DataScanCoverageGroup;
    functions: DataScanCoverageGroup;
  };
  notScanned: DataScanCoverageGroup;
  truncated: boolean;
}

export interface DataTypeInfo {
  type: string;
  category: DataCategory;
  sensitivity: 'high' | 'medium';
  frameworks: DataFramework[];
}

export interface DataTypeSummary extends DataTypeInfo {
  assets: number;
}

export interface DataSecurityAlert {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  riskScore: number;
  assetName: string;
  assetType: string;
}

export interface DataAssetDetail {
  asset: DataSecurityAsset;
  dataTypes: DataTypeInfo[];
  stale: boolean;
  tagGap: 'untagged' | 'under-classified' | null;
  issues: DataSecurityAlert[];
  issuesUnavailable: boolean;
  readers: { items: SecretReader[]; truncated: boolean; unavailable: boolean } | null;
  // Stored JSON of where the finding matched; read it with assetLocations.
  locations: string | null;
}

export interface DataSecurity {
  assets: DataSecurityAsset[];
  dataTypes: DataTypeSummary[];
  alerts: {
    bySeverity: Record<Severity, number>;
  };
  coverage: DataScanCoverage;
  truncated: boolean;
  issuesUnavailable: boolean;
}

export interface SecretReaderCount {
  total: number;
  broad: number;
  // The account had more policy rows than were read: the count is a minimum.
  partial: boolean;
}

export interface SecretReaderCounts {
  counts: Record<string, SecretReaderCount>;
  unavailableAccounts: number;
  partialAccounts: number;
  truncated: boolean;
}

export interface SecretInventory {
  items: SecretInventoryItem[];
  truncated: boolean;
  issuesUnavailable: boolean;
}

export interface SecretReaderGrant {
  policyName: string;
  policyKind: 'inline' | 'managed' | 'aws-managed';
  // By the secret's own ARN, a pattern, every resource, or all but some.
  scope: 'secret' | 'pattern' | 'all' | 'not-resource';
  notAction: boolean;
  conditional: boolean;
}

export interface SecretReader {
  id: string;
  name: string;
  type: 'role' | 'user' | 'group';
  admin: boolean;
  mayBeDenied: boolean;
  grants: SecretReaderGrant[];
}

export interface SecretDetail {
  item: SecretInventoryItem;
  issuesUnavailable: boolean;
  // Null for SSM parameters, which this does not evaluate.
  readers: { items: SecretReader[]; truncated: boolean; unavailable: boolean } | null;
}

export interface ReadableSecretGrant extends SecretReaderGrant {
  // The group or role that holds the grant; null when the principal holds it.
  via: { id: string; name: string; type: SecretReader['type'] } | null;
}

export interface ReadableSecret {
  id: string;
  name: string;
  accountId: string;
  region: string;
  mayBeDenied: boolean;
  grants: ReadableSecretGrant[];
}

export interface ReadableSecrets {
  // The groups or role whose policies were included, besides the principal's own.
  through: Array<{ id: string; name: string; type: SecretReader['type'] }>;
  items: ReadableSecret[];
  truncated: boolean;
}
