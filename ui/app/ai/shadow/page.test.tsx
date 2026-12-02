import { render, screen } from '@testing-library/react';
import { getAccounts, getAiInvocationAnomalies, getAiShadow } from '@/lib/api';
import type { InvocationAnomaliesResponse, ShadowAiResponse } from '@/types';
import ShadowAiPage from './page';

jest.mock('@/lib/api', () => ({
  ...jest.requireActual('@/lib/api'),
  getAccounts: jest.fn(),
  getAiInvocationAnomalies: jest.fn(),
  getAiShadow: jest.fn(),
}));

function response(overrides: Partial<ShadowAiResponse> = {}): ShadowAiResponse {
  return {
    anomalies: [
      {
        arn: 'arn:aws:khalifa:anomaly:111122223333:cloudtrail-anomaly/SHADOW_AI_USAGE/abc',
        principalArn: 'arn:aws:sts::111122223333:assumed-role/MysteryTeam',
        accountId: '111122223333',
        sourceIp: '203.0.113.11',
        eventCount: 3,
        firstSeen: '2026-11-24T08:00:00Z',
        lastSeen: '2026-11-24T09:00:00Z',
        detail: 'CreateNotebookInstance, ListAgents',
        observedAt: '2026-11-24T10:00:00Z',
      },
    ],
    coverage: {
      plane: 'management',
      windowDays: 7,
      detail:
        'Bedrock and SageMaker management-plane API calls recorded in CloudTrail. Model-invocation (data-plane) events — InvokeModel, InvokeAgent, InvokeEndpoint — are visible only when CloudTrail data events are enabled; Khalifa cannot verify that setting, so treat this as the management-plane view.',
      lastAnomalyObservedAt: '2026-11-24T10:00:00Z',
      freshness: 'aging',
    },
    ingress: {
      enabled: false,
      sources: [],
      lastEventAt: null,
      lagSeconds: null,
      note: 'Detection ingress is not configured, so findings are evaluated at the scheduled cadence.',
    },
    ...overrides,
  };
}

function invocationResponse(
  overrides: Partial<InvocationAnomaliesResponse> = {}
): InvocationAnomaliesResponse {
  return {
    anomalies: [
      {
        arn: 'arn:aws:khalifa:anomaly:111122223333:cloudtrail-anomaly/AI_INVOCATION_FIRST_USE/abc',
        anomalyType: 'AI_INVOCATION_FIRST_USE',
        principalArn: 'arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1',
        accountId: '111122223333',
        eventCount: 480,
        firstSeen: '2026-11-24T08:00:00Z',
        lastSeen: '2026-11-24T09:00:00Z',
        detail: 'models: anthropic.claude-3-sonnet',
        baselineMean: 0,
        baselineDays: 30,
        deviation: null,
        observedAt: '2026-11-24T10:00:00Z',
      },
    ],
    coverage: {
      source: 'model-invocation-logs',
      windowDays: 7,
      baselineDays: 30,
      detail:
        'Per-principal invocation-volume baselines from operator-enabled Bedrock model invocation logs (S3, catalogued by the deploy module). The input is off unless the deployment sets model_invocation_logs_s3_uri and the CloudTrail analyzer runs, so an empty list means "not recorded", never "none happened". The Glue catalogue omits prompt and response bodies by design.',
      lastAnomalyObservedAt: '2026-11-24T10:00:00Z',
      freshness: 'fresh',
    },
    ...overrides,
  };
}

describe('ShadowAiPage', () => {
  beforeEach(() => {
    (getAccounts as jest.Mock).mockResolvedValue({
      accounts: [{ id: '111122223333', name: 'payments-prod' }],
    });
    (getAiShadow as jest.Mock).mockReset().mockResolvedValue(response());
    (getAiInvocationAnomalies as jest.Mock).mockReset().mockResolvedValue(invocationResponse());
  });

  it('renders the model-invocation baselines card with its coverage statement', async () => {
    render(<ShadowAiPage />);

    expect(
      await screen.findByRole('heading', { name: 'Model-invocation baselines (1)' })
    ).toBeInTheDocument();
    expect(screen.getByText(/model_invocation_logs_s3_uri/)).toBeInTheDocument();
    expect(
      screen.getByText('arn:aws:sts::111122223333:assumed-role/AgentRunner/session-1')
    ).toBeInTheDocument();
    expect(screen.getByText('first use')).toBeInTheDocument();
    expect(screen.getByText('anthropic.claude-3-sonnet')).toBeInTheDocument();
    expect(screen.getByText('480')).toBeInTheDocument();
  });

  it('shows the baselines card as empty with an honest note when nothing deviates', async () => {
    (getAiInvocationAnomalies as jest.Mock).mockResolvedValue(
      invocationResponse({ anomalies: [] })
    );
    render(<ShadowAiPage />);

    expect(
      await screen.findByRole('heading', { name: 'Model-invocation baselines (0)' })
    ).toBeInTheDocument();
    expect(screen.getByText('No invocation-volume deviations')).toBeInTheDocument();
    expect(screen.getByText(/not proof that no usage exists/)).toBeInTheDocument();
  });

  it('renders the coverage statement, account name, and the anomaly row', async () => {
    render(<ShadowAiPage />);

    expect(await screen.findByRole('heading', { name: 'Anomalies (1)' })).toBeInTheDocument();
    expect(screen.getByTestId('ingress-note')).toHaveTextContent('scheduled cadence');
    expect(screen.getByText(/data events are enabled/)).toBeInTheDocument();
    expect(screen.getByText('payments-prod')).toBeInTheDocument();
    expect(
      screen.getByText('arn:aws:sts::111122223333:assumed-role/MysteryTeam')
    ).toBeInTheDocument();
    expect(screen.getByText('CreateNotebookInstance, ListAgents')).toBeInTheDocument();
    expect(screen.getByText(/more than two days old/)).toBeInTheDocument();
  });

  it('keeps the management-plane caveat on an empty list', async () => {
    (getAiShadow as jest.Mock).mockResolvedValue(
      response({
        anomalies: [],
        coverage: {
          ...response().coverage,
          lastAnomalyObservedAt: null,
          freshness: 'unknown',
        },
      })
    );

    render(<ShadowAiPage />);

    expect(await screen.findByText('No shadow-AI usage recorded')).toBeInTheDocument();
    expect(screen.getByText(/not proof that no AI usage exists/)).toBeInTheDocument();
    expect(screen.getByText(/unknown freshness, not a clean estate/)).toBeInTheDocument();
  });
});
