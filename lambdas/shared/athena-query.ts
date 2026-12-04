import {
  AthenaClient,
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
  type Row,
} from '@aws-sdk/client-athena';

/**
 * The Athena run-loop shared by the log analyzers: start with the configured
 * result location and workgroup, poll to completion, then page the raw rows
 * (one header row skipped per page). Extracted from the CloudTrail analyzer so
 * the flow analyzer runs the same loop rather than a second copy.
 */

export interface AthenaQueryConfig {
  athenaWorkgroup: string;
  athenaResultsLocation: string;
}

const COMPLETION_ATTEMPTS = 50;
const COMPLETION_DELAY_MS = 5_000;

export async function startAthenaQuery(
  query: string,
  config: AthenaQueryConfig,
  athenaClient: AthenaClient
): Promise<string> {
  const result = await athenaClient.send(
    new StartQueryExecutionCommand({
      QueryString: query,
      ResultConfiguration: { OutputLocation: config.athenaResultsLocation },
      WorkGroup: config.athenaWorkgroup,
    })
  );
  if (!result.QueryExecutionId) {
    throw new Error('Failed to start Athena query: response did not include a query execution ID');
  }
  return result.QueryExecutionId;
}

export async function waitForAthenaQuery(
  executionId: string,
  athenaClient: AthenaClient,
  sleep: (milliseconds: number) => Promise<void>,
  signal?: AbortSignal
): Promise<void> {
  for (let attempt = 0; attempt < COMPLETION_ATTEMPTS; attempt++) {
    const result = await athenaClient.send(
      new GetQueryExecutionCommand({ QueryExecutionId: executionId })
    );
    if (signal?.aborted) throw new Error('Athena analysis aborted');

    const state = result.QueryExecution?.Status?.State;
    if (state === 'SUCCEEDED') return;
    if (state === 'FAILED' || state === 'CANCELLED') {
      throw new Error(`Athena query ${state}: ${result.QueryExecution?.Status?.StateChangeReason}`);
    }
    if (state !== 'QUEUED' && state !== 'RUNNING') {
      throw new Error(`Athena query returned unexpected state: ${state || 'missing'}`);
    }
    await sleep(COMPLETION_DELAY_MS);
  }
  throw new Error('Athena query timed out');
}

export async function fetchAthenaRows(
  executionId: string,
  athenaClient: AthenaClient
): Promise<Row[]> {
  const rows: Row[] = [];
  let nextToken: string | undefined;
  let isFirstRow = true;

  do {
    const response = await athenaClient.send(
      new GetQueryResultsCommand({ QueryExecutionId: executionId, NextToken: nextToken })
    );
    for (const row of (response.ResultSet?.Rows || []) as Row[]) {
      if (isFirstRow) {
        isFirstRow = false;
        continue;
      }
      rows.push({ Data: row.Data || [] });
    }
    nextToken = response.NextToken;
  } while (nextToken);

  return rows;
}

// The whole loop for callers that do not need the execution id: start, poll
// to completion, then page the raw rows.
export async function runAthenaRows(
  query: string,
  config: AthenaQueryConfig,
  athenaClient: AthenaClient,
  sleep: (milliseconds: number) => Promise<void>,
  signal?: AbortSignal
): Promise<Row[]> {
  const executionId = await startAthenaQuery(query, config, athenaClient);
  await waitForAthenaQuery(executionId, athenaClient, sleep, signal);
  return fetchAthenaRows(executionId, athenaClient);
}
