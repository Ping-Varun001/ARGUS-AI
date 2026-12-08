import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { LiveActivityPage } from '../pages/LiveActivityPage';
import * as apiClient from '../api/client';
import type { GatewayHealth, GatewaySubmitResult } from '../types';

const MOCK_GW_ONLINE: GatewayHealth = {
  gateway_available: true,
  gateway_host: '127.0.0.1',
  gateway_port: 8082,
  gateway_status: 'healthy',
  destination_available: true,
  destination_host: '127.0.0.1',
  destination_port: 8080,
  analysis_api_status: 'healthy',
  failure_policy: 'fail_closed',
  error_detail: null,
  timestamp_utc: '2026-12-08T11:30:00Z',
};

const MOCK_GW_OFFLINE: GatewayHealth = {
  ...MOCK_GW_ONLINE,
  gateway_available: false,
  gateway_status: 'unavailable',
  error_detail: 'ConnectError',
};

const MOCK_SUBMIT_BLOCK: GatewaySubmitResult = {
  correlation_id: 'web-block-999',
  event_id: 'evt-web-block-999',
  destination_host: '127.0.0.1',
  proxy_http_status: 403,
  policy_decision: 'BLOCK',
  inspection_status: 'inspected',
  enforcement_status: 'blocked',
  risk_score: 50,
  risk_level: 'medium',
  matched_rule_ids: ['POL-MAND-SEC-001'],
  reason_codes: ['DECISION_ROW_2_MANDATORY_BLOCK'],
  explanation: 'Request was BLOCKED by mandatory rule POL-MAND-SEC-001.',
  warning_header: null,
  destination_receipt_status: 'confirmed_absent',
  destination_receipt_sha256: null,
  destination_receipt_bytes: null,
  gateway_response_detail: { error: 'Forbidden' },
  timestamp_utc: '2026-12-08T11:30:01Z',
};

describe('LiveActivityPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('shows gateway online status and submits user input through gateway', async () => {
    vi.spyOn(apiClient, 'fetchGatewayHealth').mockResolvedValue(MOCK_GW_ONLINE);
    const submitSpy = vi
      .spyOn(apiClient, 'submitGatewayActivity')
      .mockResolvedValueOnce(MOCK_SUBMIT_BLOCK);
    const onInspectEvent = vi.fn();

    render(<LiveActivityPage onInspectEvent={onInspectEvent} />);

    await waitFor(() => {
      expect(screen.getByText(/Gateway Online \(127\.0\.0\.1:8082\)/i)).toBeInTheDocument();
    });

    const payloadBox = screen.getByLabelText(/User Input \/ Outbound Payload/i);
    fireEvent.change(payloadBox, {
      target: { value: '{"api_key": "ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef"}' },
    });

    const submitBtn = screen.getByRole('button', {
      name: /Send Activity Through ARGUS Gateway/i,
    });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(submitSpy).toHaveBeenCalledTimes(1);
    });

    await waitFor(() => {
      expect(screen.getByText(/BLOCK — HTTP 403/i)).toBeInTheDocument();
      expect(screen.getByText(/CONFIRMED ABSENT \(404\)/i)).toBeInTheDocument();
      expect(screen.getByText('POL-MAND-SEC-001')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Inspect Full 5-Stage Audit Trace/i }));
    expect(onInspectEvent).toHaveBeenCalledWith('evt-web-block-999');
  });

  it('displays explicit warning when mitmproxy gateway is unavailable', async () => {
    vi.spyOn(apiClient, 'fetchGatewayHealth').mockResolvedValue(MOCK_GW_OFFLINE);

    render(<LiveActivityPage onInspectEvent={vi.fn()} />);

    await waitFor(() => {
      expect(
        screen.getByText(/mitmproxy Security Gateway is currently unreachable on 127\.0\.0\.1:8082/i)
      ).toBeInTheDocument();
    });
  });
});
