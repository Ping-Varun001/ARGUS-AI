import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { DecisionBadge, EnforcementBadge, InspectionBadge, RiskScoreBadge } from '../components/Badges';
import { SafeText } from '../components/SafeText';
import { LoadingSkeleton, EmptyState, ErrorAlert } from '../components/States';

describe('Badges and Visual Discrimination', () => {
  it('renders Policy Decision badges with accessible labels', () => {
    const { rerender } = render(<DecisionBadge decision="ALLOW" />);
    expect(screen.getByLabelText('Policy Decision: ALLOW')).toBeInTheDocument();

    rerender(<DecisionBadge decision="BLOCK" />);
    expect(screen.getByLabelText('Policy Decision: BLOCK')).toBeInTheDocument();

    rerender(<DecisionBadge decision="WARN" />);
    expect(screen.getByLabelText('Policy Decision: WARN')).toBeInTheDocument();

    rerender(<DecisionBadge decision="ESCALATE" />);
    expect(screen.getByLabelText('Policy Decision: ESCALATE')).toBeInTheDocument();
  });

  it('renders Enforcement Outcome badges distinct from Policy Decision', () => {
    const { rerender } = render(<EnforcementBadge status="forwarded" />);
    expect(screen.getByLabelText('Observed Enforcement: Forwarded')).toBeInTheDocument();

    rerender(<EnforcementBadge status="blocked" />);
    expect(screen.getByLabelText('Observed Enforcement: Blocked (Dropped)')).toBeInTheDocument();

    rerender(<EnforcementBadge status="enforcement_failed" />);
    expect(screen.getByLabelText('Observed Enforcement: Enforcement Failed')).toBeInTheDocument();
  });

  it('renders honest inspection status badges', () => {
    const { rerender } = render(<InspectionBadge status="inspected" />);
    expect(screen.getByLabelText('Inspection Status: Inspected')).toBeInTheDocument();

    rerender(<InspectionBadge status="metadata_only" />);
    expect(screen.getByLabelText('Inspection Status: Metadata Only (CONNECT)')).toBeInTheDocument();

    rerender(<InspectionBadge status="body_too_large" />);
    expect(screen.getByLabelText('Inspection Status: Body Too Large')).toBeInTheDocument();
  });

  it('renders risk score with score and level', () => {
    render(<RiskScoreBadge score={75.5} level="high" />);
    expect(screen.getByLabelText('Risk Score: 75.5, Level: high')).toBeInTheDocument();
    expect(screen.getByText('75.5')).toBeInTheDocument();
    expect(screen.getByText('(high)')).toBeInTheDocument();
  });
});

describe('SafeText Redaction and Sanitization', () => {
  it('renders safe content as-is', () => {
    render(<SafeText content="https://api.corp.internal/v1/health" />);
    expect(screen.getByText('https://api.corp.internal/v1/health')).toBeInTheDocument();
  });

  it('redacts cleartext synthetic secret keys', () => {
    render(<SafeText content="Config: AKIAIOSFODNN7EXAMPLE key" />);
    expect(screen.queryByText(/AKIAIOSFODNN7EXAMPLE/)).not.toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED_SECRET\]/)).toBeInTheDocument();
  });

  it('redacts bearer tokens', () => {
    render(<SafeText content="Authorization: Bearer secret_token_xyz" />);
    expect(screen.queryByText(/secret_token_xyz/)).not.toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED_SECRET\]/)).toBeInTheDocument();
  });

  it('handles null or empty content gracefully', () => {
    render(<SafeText content={null} />);
    expect(screen.getByText('—')).toBeInTheDocument();
  });
});

describe('States: Loading, Empty, and Error', () => {
  it('renders loading skeleton with accessible status role', () => {
    render(<LoadingSkeleton rows={4} />);
    expect(screen.getByRole('status', { name: /loading audit records/i })).toBeInTheDocument();
  });

  it('renders empty state with custom title and refresh callback', () => {
    const onRefresh = vi.fn();
    render(<EmptyState title="No Records" onRefresh={onRefresh} />);
    expect(screen.getByText('No Records')).toBeInTheDocument();

    const refreshBtn = screen.getByRole('button', { name: /refresh/i });
    refreshBtn.click();
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });

  it('renders error alert with message and retry button', () => {
    const onRetry = vi.fn();
    render(<ErrorAlert message="HTTP 500 Connection Refused" onRetry={onRetry} />);
    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.getByText('HTTP 500 Connection Refused')).toBeInTheDocument();

    const retryBtn = screen.getByRole('button', { name: /retry/i });
    retryBtn.click();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
