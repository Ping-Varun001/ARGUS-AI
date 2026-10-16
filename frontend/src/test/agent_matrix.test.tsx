import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { AgentStatusMatrix } from '../components/AgentStatusMatrix';
import type { AgentRun } from '../types';

describe('AgentStatusMatrix Component', () => {
  it('renders all 7 fixed agents in the pipeline', () => {
    const runs: AgentRun[] = [
      {
        agent_name: 'content_inspection_agent',
        status: 'completed',
        schema_version: '1.0.0',
        started_at: null,
        completed_at: null,
        latency_ms: 8.5,
        reason_codes: ['CONTENT_INSPECTED_CLEAN'],
        limitations: [],
        error_code: null,
      },
    ];

    render(<AgentStatusMatrix agentRuns={runs} />);

    expect(screen.getByText('Content Inspection')).toBeInTheDocument();
    expect(screen.getByText('Destination Trust')).toBeInTheDocument();
    expect(screen.getByText('Behavior / Insider-Risk')).toBeInTheDocument();
    expect(screen.getByText('Policy Evaluation')).toBeInTheDocument();
    expect(screen.getByText('Risk Assessment')).toBeInTheDocument();
    expect(screen.getByText('LLM-Assisted Semantic')).toBeInTheDocument();
    expect(screen.getByText('Explanation Synthesis')).toBeInTheDocument();
  });

  it('visibly renders failed and timed_out statuses with reason codes', () => {
    const runs: AgentRun[] = [
      {
        agent_name: 'content_inspection_agent',
        status: 'failed',
        schema_version: '1.0.0',
        started_at: null,
        completed_at: null,
        latency_ms: 12.0,
        reason_codes: ['DETECTOR_PARSER_CRASH'],
        limitations: ['Subprocess isolation aborted.'],
        error_code: 'ERR_PROCESS_EXIT_1',
      },
      {
        agent_name: 'destination_trust_agent',
        status: 'timed_out',
        schema_version: '1.0.0',
        started_at: null,
        completed_at: null,
        latency_ms: 100.1,
        reason_codes: ['AGENT_TIMEOUT_EXCEEDED'],
        limitations: ['Execution exceeded 100ms ceiling.'],
        error_code: 'ERR_TIMEOUT',
      },
      {
        agent_name: 'llm_assisted_agent',
        status: 'skipped',
        schema_version: '1.0.0',
        started_at: null,
        completed_at: null,
        latency_ms: 0.1,
        reason_codes: ['LLM_DISABLED', 'AGENT_NOT_CONFIGURED'],
        limitations: ['Optional provider unconfigured.'],
        error_code: null,
      },
    ];

    render(<AgentStatusMatrix agentRuns={runs} />);

    // Failed agent assertions
    expect(screen.getByLabelText('content_inspection_agent: Failed')).toBeInTheDocument();
    expect(screen.getByText('DETECTOR_PARSER_CRASH')).toBeInTheDocument();

    // Timed out agent assertions
    expect(screen.getByLabelText('destination_trust_agent: Timed Out')).toBeInTheDocument();
    expect(screen.getByText('AGENT_TIMEOUT_EXCEEDED')).toBeInTheDocument();

    // Skipped agent assertions
    expect(screen.getByLabelText('llm_assisted_agent: Skipped / Not Run')).toBeInTheDocument();
    expect(screen.getByText('LLM_DISABLED')).toBeInTheDocument();
    expect(screen.getByText('AGENT_NOT_CONFIGURED')).toBeInTheDocument();
  });
});
