/** EXCEPTION: passes except for findings under an accepted, unexpired exception. */
export type PublishableStatus = 'PASS' | 'FAIL' | 'EXCEPTION';

export interface PublishableRequirement {
  requirement: string;
  title: string;
  section: string;
  status: PublishableStatus;
}

export type PublishedFramework =
  | 'CIS_AWS_FOUNDATIONS'
  | 'SOC2'
  | 'ISO27001'
  | 'PCI_DSS'
  | 'NIST_800_53'
  | 'NIST_CSF'
  | 'ISO_27017'
  | 'ISO_27018'
  | 'ISO_42001'
  | 'NIST_AI_RMF';

/** Canonical first, then the mapped frameworks in display order. */
export const PUBLISHED_FRAMEWORKS: PublishedFramework[] = [
  'CIS_AWS_FOUNDATIONS',
  'SOC2',
  'ISO27001',
  'PCI_DSS',
  'NIST_800_53',
  'NIST_CSF',
  'ISO_27017',
  'ISO_27018',
  'ISO_42001',
  'NIST_AI_RMF',
];

export const MAPPED_PUBLISHED_FRAMEWORKS: Array<
  Exclude<PublishedFramework, 'CIS_AWS_FOUNDATIONS'>
> = [
  'SOC2',
  'ISO27001',
  'PCI_DSS',
  'NIST_800_53',
  'NIST_CSF',
  'ISO_27017',
  'ISO_27018',
  'ISO_42001',
  'NIST_AI_RMF',
];

export interface PublishableMappedRequirement extends PublishableRequirement {
  framework: Exclude<PublishedFramework, 'CIS_AWS_FOUNDATIONS'>;
}

export interface PublishableProjection {
  metric: 'openIssuesBySeverity' | 'openRiskScore' | 'sloBurning';
  perDay: number;
  confidence: 'high' | 'medium' | 'low';
  basisDays: number;
  horizonDays: number;
  projectedValue: number;
  note?: string;
}

export interface PublishableResponse {
  status: 'OK' | 'STALE' | 'MISSING';
  generatedAt: string | null;
  requirements: PublishableRequirement[];
  mappedFrameworks?: PublishableMappedRequirement[];
  /** Hours after which a record is STALE; absent on older APIs. */
  maxAgeHours?: number;
  /** Only present while status is OK; absent when trends are unreadable. */
  projections?: PublishableProjection[];
  /**
   * The vendor-register subprocessor feed, only while status is OK and the
   * deployment wires the register. Present (even empty) replaces the
   * hand-maintained site-config list; absent keeps it.
   */
  subprocessors?: PublishableSubprocessor[];
  subprocessorsLastUpdated?: string;
}

/** The four disclosure fields of a public subprocessor entry. */
export interface PublishableSubprocessor {
  name: string;
  purpose: string;
  location: string;
  dpaUrl?: string;
}

export type TrustControlStatus = 'implemented' | 'partial' | 'planned';
export type TrustFrameworkStatus = 'in-progress' | 'planned';

/**
 * The generated sections of trust.config.json. They match the public
 * Fimil-dev/trust-center Zod schema (src/config/schema.ts) for `frameworks`
 * and `controls`; the hand-edited config keeps everything else.
 */
export interface TrustConfigFragment {
  frameworks: Array<{
    id: PublishedFramework;
    name: string;
    status: TrustFrameworkStatus;
    description: string;
    lastVerified?: string;
  }>;
  controls: Array<{
    framework: PublishedFramework;
    domain: string;
    items: Array<{
      title: string;
      description: string;
      status: TrustControlStatus;
    }>;
  }>;
  /** Posture transitions since the previous publish, newest first. */
  changelog?: ChangelogEntry[];
  /**
   * Public subprocessor disclosure from the vendor register. Present (even
   * empty) replaces the site-config list downstream; absent falls back to it.
   */
  subprocessors?: PublishableSubprocessor[];
  subprocessorsLastUpdated?: string;
  /**
   * Direction of the posture series, only while the record is OK. Labels are
   * fixed strings chosen here (never taken from the API response), so the
   * public page can only ever show reviewed wording beside plain numbers.
   */
  projections?: Array<{
    label: string;
    perDay: number;
    confidence: 'high' | 'medium' | 'low';
    basisDays: number;
    horizonDays: number;
    projectedValue: number;
  }>;
}

export interface ChangelogEntry {
  date: string;
  title: string;
  description?: string;
}

/** Machine-readable answer sheet, statuses only. */
export interface Questionnaire {
  generatedAt: string;
  source: 'khalifa-trust-center-sync';
  note: string;
  recordGeneratedAt: string | null;
  maxAgeHours?: number;
  frameworks: Array<{
    id: PublishedFramework;
    name: string;
    requirements: Array<{
      id: string;
      title: string;
      section: string;
      answer: TrustControlStatus;
    }>;
  }>;
  /**
   * Reviewed question/answer entries from the deployment's knowledge file.
   * An entry publishes only while every requirement it cites is implemented
   * and publishable; otherwise it is withheld by id with the reason and the
   * answer text is not emitted at all (fail-closed).
   */
  answers?: QuestionnaireAnswer[];
}

export type QuestionnaireAnswer =
  | { id: string; question: string; answer: string; supports: string[] }
  | { id: string; question: string; withheld: true; reason: string };

/** Persisted between publishes (locally and as a public static asset). */
export interface PostureState {
  updatedAt: string;
  posture: Record<string, TrustControlStatus>;
  changelog: ChangelogEntry[];
}

export interface BuildMeta {
  generatedAt: string;
  framework: {
    id: 'CIS_AWS_FOUNDATIONS';
    name: string;
    version: string;
  };
  source: {
    endpoint: string;
    recordStatus: 'OK';
    recordGeneratedAt: string | null;
    /** Age of the assessed record at build time, in whole hours. */
    recordAgeHours?: number;
    /** The staleness window the API enforces, as published by the endpoint. */
    maxAgeHours?: number;
  };
  counts: {
    requirements: number;
    pass: number;
    fail: number;
    domains: number;
  };
  generator: {
    name: 'khalifa-trust-center-sync';
  };
}
