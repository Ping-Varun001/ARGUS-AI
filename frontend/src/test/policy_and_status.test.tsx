import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { PolicyRulesPage } from '../pages/PolicyRulesPage';
import { SystemStatusPage } from '../pages/SystemStatusPage';
import * as apiClient from '../api/client';
import { MOCK_POLICY_CONFIG, MOCK_SYSTEM_STATUS } from './fixtures';

describe('PolicyRulesPage (Read-Only)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders read-only policy rules and precedence table', async () => {
    vi.spyOn(apiClient, 'fetchPolicyConfig').mockResolvedValueOnce(MOCK_POLICY_CONFIG);

    render(<PolicyRulesPage />);

    await waitFor(() => {
      expect(screen.getByTestId('policy-rules-view')).toBeInTheDocument();
    });

    expect(screen.getByText(/Active Deterministic Policy Rules \(Read-Only\)/i)).toBeInTheDocument();
    expect(screen.getByText('POL-MAND-SEC-001')).toBeInTheDocument();
    expect(screen.getByText('POL-MAND-DEST-001')).toBeInTheDocument();
    expect(screen.getByText('Mandatory Synthetic Secret Block')).toBeInTheDocument();
    expect(screen.getByText(/Deterministic Decision Precedence Table/i)).toBeInTheDocument();
  });
});

describe('SystemStatusPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders system status, database connection, and registered agent count', async () => {
    vi.spyOn(apiClient, 'fetchSystemStatus').mockResolvedValueOnce(MOCK_SYSTEM_STATUS);

    render(<SystemStatusPage />);

    await waitFor(() => {
      expect(screen.getByTestId('system-status-view')).toBeInTheDocument();
    });

    expect(screen.getByText('operational')).toBeInTheDocument();
    expect(screen.getByText('Connected')).toBeInTheDocument();
    expect(screen.getByText('42 events persisted')).toBeInTheDocument();
    expect(screen.getByText('7 Agents')).toBeInTheDocument();
  });
});
