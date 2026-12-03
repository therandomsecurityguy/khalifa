import { buildCoverage, buildFinding, EVENT_FINDINGS_SCOPE, FINDINGS_SCOPE } from './graph';
import type { ClassificationResult } from './classifier';

const result: ClassificationResult = {
  piiTypes: ['email'],
  secretCount: 0,
  matches: [{ piiType: 'email', count: 2, confidence: 0.9 }],
  sampleSize: 4,
  skippedKms: 0,
  confidence: 0.9,
  scannedAt: '2026-09-10T12:00:00.000Z',
  classifier: 'regex',
  locations: [{ ref: 'a/contact.csv', piiTypes: ['email'], count: 2 }],
};

describe('buildFinding', () => {
  it('carries the locations and the run scope, never the matched values', () => {
    const { node, edge } = buildFinding('arn:aws:s3:::b', result, '111122223333', 'run-1');

    expect(node.label).toBe('DataClassificationFinding');
    expect(node.properties).toMatchObject({
      account_id: '111122223333',
      pii_types: '["email"]',
      locations: '[{"ref":"a/contact.csv","piiTypes":["email"],"count":2}]',
      data_classification: 'restricted',
      collection_scope: FINDINGS_SCOPE,
      collection_run_id: 'run-1',
    });
    expect(edge).toMatchObject({ from: node.id, to: 'arn:aws:s3:::b', label: 'CLASSIFIES' });
  });

  it('uses the event scope for the event-driven path', () => {
    const { node } = buildFinding(
      'arn:aws:s3:::b',
      result,
      undefined,
      'run-2',
      EVENT_FINDINGS_SCOPE
    );
    expect(node.properties.collection_scope).toBe('dspm-event-findings');
    expect(node.properties.account_id).toBe('');
  });
});

describe('buildCoverage', () => {
  it('records the engine and clears failure fields on success', () => {
    const { node, edge } = buildCoverage(
      { arn: 'arn:aws:s3:::b', engine: 'macie' },
      '111122223333',
      'run-1',
      '2026-09-10T12:00:00.000Z'
    );

    expect(node).toMatchObject({
      id: 'arn:aws:s3:::b/dspm-coverage',
      label: 'DataScanCoverage',
      properties: {
        engine: 'macie',
        failed_engine: '',
        error_type: '',
        collection_scope: FINDINGS_SCOPE,
        collection_run_id: 'run-1',
      },
    });
    expect(edge).toMatchObject({ from: node.id, to: 'arn:aws:s3:::b', label: 'COVERS' });
  });

  it('records a failure with its engine and type, from the fixed set', () => {
    const { node } = buildCoverage(
      {
        arn: 'arn:aws:lambda:us-west-2:1:function:f',
        engine: 'regex',
        error: 'Throttling',
        errorType: 'throttled',
        failedEngine: 'regex',
      },
      undefined,
      'run-2',
      '2026-09-10T12:00:00.000Z'
    );

    expect(node.properties).toMatchObject({
      engine: 'failed',
      failed_engine: 'regex',
      error_type: 'throttled',
    });
  });
});
