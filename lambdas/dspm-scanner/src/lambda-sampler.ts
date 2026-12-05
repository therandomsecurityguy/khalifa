import { LambdaClient, ListFunctionsCommand } from '@aws-sdk/client-lambda';
import { appendAll } from '../../shared/arrays';
import {
  matchLocation,
  type Classifier,
  type ClassificationMatch,
  type ClassificationResult,
  type MatchLocation,
} from './classifier';
import { aggregateResults, scanErrorType } from './s3-sampler';
import type { ScanErrorType } from './graph';

export interface LambdaScanResult {
  functionArn: string;
  functionName: string;
  result: ClassificationResult | null;
  error?: string;
  errorType?: ScanErrorType;
}

const LIST_PAGE_SIZE = 50;

export async function scanLambdaFunctions(
  lambdaClient: LambdaClient,
  classifiers: Classifier[]
): Promise<LambdaScanResult[]> {
  const results: LambdaScanResult[] = [];
  let marker: string | undefined;

  do {
    const response = await lambdaClient.send(
      new ListFunctionsCommand({ Marker: marker, MaxItems: LIST_PAGE_SIZE })
    );

    for (const fn of response.Functions || []) {
      if (!fn.FunctionArn || !fn.FunctionName) continue;

      try {
        // Variables under a customer KMS key the collector cannot decrypt come
        // back as an error instead of values: unknown, not clean.
        if (fn.Environment?.Error) {
          results.push({
            functionArn: fn.FunctionArn,
            functionName: fn.FunctionName,
            result: null,
            error: 'environment variables not readable',
            errorType: 'access-denied',
          });
          continue;
        }

        const variables = fn.Environment?.Variables || {};
        const keys = Object.keys(variables);

        if (keys.length === 0) {
          results.push({
            functionArn: fn.FunctionArn,
            functionName: fn.FunctionName,
            result: null,
          });
          continue;
        }

        // Environment values are scanned in memory and never persisted; only
        // aggregated classification counts are written to the graph. The
        // variable name is the location a match is attributed to.
        const allMatches: ClassificationMatch[] = [];
        const locations: Array<MatchLocation | null> = [];
        for (const key of keys) {
          const keyMatches: ClassificationMatch[] = [];
          for (const classifier of classifiers) {
            appendAll(keyMatches, await classifier.classify(variables[key] ?? ''));
          }
          appendAll(allMatches, keyMatches);
          locations.push(matchLocation(key, keyMatches));
        }

        results.push({
          functionArn: fn.FunctionArn,
          functionName: fn.FunctionName,
          result: aggregateResults(allMatches, keys.length, 0, classifiers, undefined, locations),
        });
      } catch (e) {
        results.push({
          functionArn: fn.FunctionArn,
          functionName: fn.FunctionName,
          result: null,
          error: e instanceof Error ? e.message : String(e),
          errorType: scanErrorType(e),
        });
      }
    }

    marker = response.NextMarker;
  } while (marker);

  return results;
}
