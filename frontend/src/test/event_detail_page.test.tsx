import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { EventDetailPage } from '../pages/EventDetailPage';
import * as apiClient from '../api/client';
import { MOCK_EVENT_DETAIL } from './fixtures';

describe('EventDetailPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders complete event detail matching database schema fields', async () => {
    vi.spyOn(apiClient, 'fetchEventDetail').mockResolvedValueOnce(MOCK_EVENT_DETAIL);

    const onBack = vi.fn();
    render(<EventDetailPage eventId="evt-002-block" onBack={onBack} />);

    await waitFor(() => {
      expect(screen.getByTestId('event-detail-view')).toBeInTheDocument();
    });

    // 1. Identifiers & Stored Values
    expect(screen.getByText('evt-002-block')).toBeInTheDocument();
    expect(screen.getByText('corr-002-block')).toBeInTheDocument();
    expect(screen.getByText(/pastebin\.com/)).toBeInTheDocument();
    expect(screen.getByText('sess-corp-anon-1122')).toBeInTheDocument();
    expect(screen.getByText('/api/post')).toBeInTheDocument();

    // 2. Visual Distinction: Policy Authority vs Observed Enforcement
    expect(screen.getByText('Deterministic Policy Authority')).toBeInTheDocument();
    expect(screen.getByText('Observed Network Enforcement')).toBeInTheDocument();
    expect(screen.getByLabelText('Policy Decision: BLOCK')).toBeInTheDocument();
    expect(screen.getByLabelText('Observed Enforcement: Blocked (Dropped)')).toBeInTheDocument();

    // 3. Matched Rules and Explanation
    expect(screen.getByText('POL-MAND-DEST-001')).toBeInTheDocument();
    expect(screen.getAllByText('POL-MAND-SEC-001').length).toBeGreaterThanOrEqual(1);
    expect(
      screen.getByText(/Request evt-002-block was BLOCKED by mandatory rule POL-MAND-DEST-001/i)
    ).toBeInTheDocument();

    // 4. Agent Pipeline Matrix
    expect(screen.getByText('5-Stage Multi-Agent Pipeline')).toBeInTheDocument();
    expect(screen.getByText('Content Inspection')).toBeInTheDocument();
    expect(screen.getByText('LLM-Assisted Semantic')).toBeInTheDocument();

    // 5. Findings with Redacted Evidence
    expect(screen.getByText('AKIA_ARGUS_TEST_REDACTED')).toBeInTheDocument();

    // Back button
    const backBtn = screen.getByRole('button', { name: /back to event list/i });
    backBtn.click();
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it('renders error state on API failure', async () => {
    vi.spyOn(apiClient, 'fetchEventDetail').mockRejectedValueOnce(
      new Error('Event with ID not found (HTTP 404)')
    );

    render(<EventDetailPage eventId="evt-missing" onBack={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
      expect(screen.getByText(/Event with ID not found/i)).toBeInTheDocument();
    });
  });
});
