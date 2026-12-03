import type { GraphEdge, GraphNode } from '../../shared/types';
import { promoteClassification, type ClassificationResult } from './classifier';

// Findings carry the run that wrote them, so a complete run can remove the
// ones it no longer produces: data deleted, a bucket untagged, a function gone.
export const FINDINGS_SCOPE = 'dspm-findings';

// Findings written by the event-driven S3 path get their own scope: those runs
// see single objects, so they must never reconcile away the scheduled run's.
export const EVENT_FINDINGS_SCOPE = 'dspm-event-findings';

// Why a scan failed, from a fixed set so no raw error text is stored.
export type ScanErrorType =
  'throttled' | 'access-denied' | 'not-found' | 'invalid-request' | 'other';

export function buildFinding(
  resourceArn: string,
  result: ClassificationResult,
  accountId: string | undefined,
  runId: string,
  scope = FINDINGS_SCOPE
): { node: GraphNode; edge: GraphEdge } {
  const findingArn = `${resourceArn}/dspm-finding`;
  const { classification, confidence } = promoteClassification(result);
  const node: GraphNode = {
    id: findingArn,
    label: 'DataClassificationFinding',
    observedAt: result.scannedAt,
    properties: {
      id: findingArn,
      arn: findingArn,
      account_id: accountId || '',
      pii_types: JSON.stringify(result.piiTypes),
      locations: JSON.stringify(result.locations ?? []),
      secret_count: result.secretCount,
      sample_size: result.sampleSize,
      skipped_kms: result.skippedKms,
      confidence,
      data_classification: classification,
      data_class_source: 'scanner',
      classifier: result.classifier,
      scanned_at: result.scannedAt,
      collection_scope: scope,
      collection_run_id: runId,
    },
  };
  const edge: GraphEdge = {
    from: findingArn,
    to: resourceArn,
    label: 'CLASSIFIES',
    observedAt: result.scannedAt,
  };
  return { node, edge };
}

export interface CoverageInput {
  arn: string;
  engine: 'macie' | 'regex' | 'none';
  error?: string;
  errorType?: ScanErrorType;
  /** The engine that was checking the resource when it failed. */
  failedEngine?: 'macie' | 'regex';
}

// How each bucket or function was covered this run, kept beside (not on) the
// collector's vertex: writing there would advance its version and make the
// collector's next, earlier-stamped write be skipped. The failure fields are
// always written so a later success clears them.
export function buildCoverage(
  result: CoverageInput,
  accountId: string | undefined,
  runId: string,
  checkedAt: string,
  scope = FINDINGS_SCOPE
): { node: GraphNode; edge: GraphEdge } {
  const id = `${result.arn}/dspm-coverage`;
  return {
    node: {
      id,
      label: 'DataScanCoverage',
      observedAt: checkedAt,
      properties: {
        id,
        account_id: accountId || '',
        engine: result.error ? 'failed' : result.engine,
        failed_engine: result.error ? (result.failedEngine ?? '') : '',
        error_type: result.error ? (result.errorType ?? 'other') : '',
        checked_at: checkedAt,
        collection_scope: scope,
        collection_run_id: runId,
      },
    },
    edge: { from: id, to: result.arn, label: 'COVERS', observedAt: checkedAt },
  };
}
