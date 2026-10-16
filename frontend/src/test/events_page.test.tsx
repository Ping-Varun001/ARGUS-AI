import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { EventsPage } from '../pages/EventsPage';
import * as apiClient from '../api/client';
import { MOCK_EVENT_SUMMARY_ALLOW, MOCK_EVENT_SUMMARY_BLOCK } from './fixtures';

describe('EventsPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders list of events retrieved from API', async () => {
    vi.spyOn(apiClient, 'fetchEvents').mockResolvedValueOnce({
      total: 2,
      limit: 25,
      offset: 0,
      events: [MOCK_EVENT_SUMMARY_ALLOW, MOCK_EVENT_SUMMARY_BLOCK],
    });

    const onSelect = vi.fn();
    render(<EventsPage onSelectEvent={onSelect} />);

    // Wait for events to load
    await waitFor(() => {
      expect(screen.getByTestId('event-row-evt-001-allow')).toBeInTheDocument();
      expect(screen.getByTestId('event-row-evt-002-block')).toBeInTheDocument();
    });

    // Check actual stored values
    expect(screen.getByText('api.approved-corp.local')).toBeInTheDocument();
    expect(screen.getByText('pastebin.com')).toBeInTheDocument();
    expect(screen.getByText('sess-corp-anon-9988')).toBeInTheDocument();
    expect(screen.getByText('sess-corp-anon-1122')).toBeInTheDocument();

    // Check badges
    expect(screen.getByLabelText('Policy Decision: ALLOW')).toBeInTheDocument();
    expect(screen.getByLabelText('Policy Decision: BLOCK')).toBeInTheDocument();
    expect(screen.getByLabelText('Observed Enforcement: Forwarded')).toBeInTheDocument();
    expect(screen.getByLabelText('Observed Enforcement: Blocked (Dropped)')).toBeInTheDocument();

    // Click inspect
    const inspectBtns = screen.getAllByRole('button', { name: /inspect/i });
    inspectBtns[0].click();
    expect(onSelect).toHaveBeenCalledWith('evt-001-allow');
  });

  it('renders empty state when API returns zero events', async () => {
    vi.spyOn(apiClient, 'fetchEvents').mockResolvedValueOnce({
      total: 0,
      limit: 25,
      offset: 0,
      events: [],
    });

    render(<EventsPage onSelectEvent={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('No Audit Events Found')).toBeInTheDocument();
    });
  });

  it('renders error state with retry on API failure', async () => {
    vi.spyOn(apiClient, 'fetchEvents').mockRejectedValueOnce(
      new Error('Failed to connect to backend API')
    );

    render(<EventsPage onSelectEvent={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeInTheDocument();
      expect(screen.getByText(/Failed to connect to backend API/i)).toBeInTheDocument();
    });
  });
});
