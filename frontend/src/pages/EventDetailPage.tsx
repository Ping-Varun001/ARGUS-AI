import React, { useState, useEffect } from 'react';
import type { EventDetail } from '../types';
import { fetchEventDetail } from '../api/client';
import {
  DecisionBadge,
  EnforcementBadge,
  InspectionBadge,
} from '../components/Badges';
import { SafeText } from '../components/SafeText';
import { AgentStatusMatrix } from '../components/AgentStatusMatrix';
import { LoadingSkeleton, ErrorAlert } from '../components/States';
import {
  ArrowLeft,
  Shield,
  Send,
  Globe,
  FileSearch,
  Clock,
} from 'lucide-react';

interface EventDetailPageProps {
  eventId: string;
  onBack: () => void;
}

export const EventDetailPage: React.FC<EventDetailPageProps> = ({ eventId, onBack }) => {
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let isMounted = true;
    setLoading(true);
    setError(null);

    fetchEventDetail(eventId)
      .then((data) => {
        if (isMounted) setDetail(data);
      })
      .catch((err: unknown) => {
        if (isMounted) {
          const msg = err instanceof Error ? err.message : 'Failed to fetch event detail';
          setError(msg);
        }
      })
      .finally(() => {
        if (isMounted) setLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [eventId]);

  if (loading) {
    return (
      <div className="space-y-4">
        <button
          onClick={onBack}
          className="inline-flex items-center text-xs text-[#9b9b9b] hover:text-white"
        >
          <ArrowLeft className="w-4 h-4 mr-1" />
          Back to Event List
        </button>
        <LoadingSkeleton rows={10} />
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className="space-y-4">
        <button
          onClick={onBack}
          className="inline-flex items-center text-xs text-[#9b9b9b] hover:text-white"
        >
          <ArrowLeft className="w-4 h-4 mr-1" />
          Back to Event List
        </button>
        <ErrorAlert message={error || 'Event not found'} onRetry={() => window.location.reload()} />
      </div>
    );
  }

  const pol = detail.policy_decision;
  const enf = detail.enforcement_result;
  const findingsCount = detail.findings ? detail.findings.length : 0;

  const riskColor =
    detail.risk_level === 'critical' || detail.risk_level === 'high'
      ? 'text-rose-400'
      : detail.risk_level === 'medium'
      ? 'text-amber-400'
      : 'text-emerald-400';

  return (
    <div className="space-y-5" data-testid="event-detail-view">
      {/* Top Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <button
          onClick={onBack}
          className="inline-flex items-center text-xs font-medium text-[#ececec] hover:text-white bg-[#171717] hover:bg-[#212121] border border-white/10 px-3 py-1.5 rounded-lg transition-colors self-start"
        >
          <ArrowLeft className="w-3.5 h-3.5 mr-1.5" />
          Back to Event List
        </button>

        <div className="flex items-center flex-wrap gap-2 text-xs text-[#9b9b9b]">
          <span className="inline-flex items-center bg-[#171717] px-2.5 py-1 rounded-lg border border-white/10 font-mono text-[#ececec]">
            {detail.event_id}
          </span>
          <span className="inline-flex items-center bg-[#171717] px-2.5 py-1 rounded-lg border border-white/10 font-mono">
            <Clock className="w-3 h-3 mr-1.5 text-[#7a7a7a]" />
            {detail.timestamp_utc ? detail.timestamp_utc.replace('T', ' ').slice(0, 19) + ' UTC' : '—'}
          </span>
        </div>
      </div>

      {/* Overview Header + 5 KPI Stat Cards */}
      <div className="bg-[#171717] border border-white/10 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-xs font-mono font-semibold px-2 py-0.5 rounded bg-[#212121] border border-white/10 text-[#ececec]">
                {detail.method}
              </span>
              <h1 className="text-base font-semibold text-[#ececec]">
                {detail.destination_host}:{detail.destination_port}
              </h1>
            </div>
            {pol?.explanation && (
              <p className="text-xs text-[#b4b4b4] mt-1.5 leading-relaxed">
                {pol.explanation}
              </p>
            )}
          </div>
        </div>

        {/* 5-Card KPI Summary Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          <div className="p-3 bg-[#111111] border border-white/10 rounded-xl">
            <div className="text-[11px] text-[#9b9b9b] mb-1.5">Policy Decision</div>
            <DecisionBadge decision={pol?.policy_decision} />
          </div>

          <div className="p-3 bg-[#111111] border border-white/10 rounded-xl">
            <div className="text-[11px] text-[#9b9b9b] mb-1.5">Enforcement</div>
            <EnforcementBadge status={enf?.enforcement_status || detail.enforcement_status} />
          </div>

          <div className="p-3 bg-[#111111] border border-white/10 rounded-xl">
            <div className="text-[11px] text-[#9b9b9b] mb-1.5">Inspection</div>
            <InspectionBadge status={detail.inspection_status} />
          </div>

          <div className="p-3 bg-[#111111] border border-white/10 rounded-xl">
            <div className="text-[11px] text-[#9b9b9b] mb-1">Risk Score</div>
            <div className={`text-lg font-semibold font-mono ${riskColor}`}>
              {detail.risk_score !== null && detail.risk_score !== undefined
                ? detail.risk_score.toFixed(1)
                : '—'}
              {detail.risk_level && (
                <span className="text-xs font-sans font-normal text-[#9b9b9b] ml-1.5 capitalize">
                  ({detail.risk_level})
                </span>
              )}
            </div>
          </div>

          <div className="p-3 bg-[#111111] border border-white/10 rounded-xl">
            <div className="text-[11px] text-[#9b9b9b] mb-1">Findings</div>
            <div
              className={`text-lg font-semibold font-mono ${
                findingsCount > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {findingsCount}
            </div>
          </div>
        </div>
      </div>

      {/* 2-Column Pipeline Grid (Screenshot 1 Top Style) */}
      <AgentStatusMatrix agentRuns={detail.agent_runs || []} />

      {/* 3-Column Clean Key-Value Cards (Screenshot 1 Bottom Style) */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Card 1: Request Context */}
        <div className="bg-[#171717] border border-white/10 rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <div className="flex items-center space-x-2">
              <Globe className="w-4 h-4 text-[#9b9b9b]" />
              <h3 className="text-xs font-semibold text-[#ececec]">Request Details</h3>
            </div>
            <span className="text-[11px] text-[#7a7a7a] font-mono uppercase">{detail.scheme}</span>
          </div>

          <div className="divide-y divide-white/5 text-xs">
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Target Port</span>
              <span className="text-[#ececec] font-mono">{detail.destination_port}</span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Path</span>
              <span className="text-[#ececec] font-mono truncate">
                <SafeText content={detail.sanitized_path} />
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Content Type</span>
              <span className="text-[#ececec] font-mono truncate">
                {detail.content_type || 'unspecified'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Payload Size</span>
              <span className="text-[#ececec] font-mono">{detail.content_length} bytes</span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Session ID</span>
              <span className="text-[#ececec] font-mono truncate">
                {detail.pseudonymous_session_id || 'None'}
              </span>
            </div>
          </div>
        </div>

        {/* Card 2: Deterministic Policy Authority */}
        <div className="bg-[#171717] border border-white/10 rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <div className="flex items-center space-x-2">
              <Shield className="w-4 h-4 text-[#9b9b9b]" />
              <h3 className="text-xs font-semibold text-[#ececec]">
                Deterministic Policy Authority
              </h3>
            </div>
            <span className="text-[11px] text-[#7a7a7a] font-mono">
              v{pol?.policy_version || '1.0.0'}
            </span>
          </div>

          <div className="divide-y divide-white/5 text-xs">
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Decision</span>
              <span className="text-[#ececec] font-semibold">
                {pol?.policy_decision || 'Pending'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Analysis Complete</span>
              <span className="text-[#ececec] font-mono">
                {pol?.analysis_complete ? 'Yes' : 'No'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Risk Tier</span>
              <span className={`font-medium capitalize ${riskColor}`}>
                {detail.risk_level || '—'}
              </span>
            </div>
            <div className="py-2 space-y-1.5">
              <span className="text-[#9b9b9b] block">Matched Rules</span>
              {pol && pol.matched_rule_ids && pol.matched_rule_ids.length > 0 ? (
                <div className="flex flex-wrap gap-1">
                  {pol.matched_rule_ids.map((rId) => (
                    <span
                      key={rId}
                      className="font-mono text-[11px] text-rose-300 bg-rose-500/10 border border-rose-500/25 px-2 py-0.5 rounded"
                    >
                      {rId}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-[#666666] italic">None (Default rule)</span>
              )}
            </div>
          </div>
        </div>

        {/* Card 3: Observed Network Enforcement */}
        <div className="bg-[#171717] border border-white/10 rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-white/10 pb-2.5">
            <div className="flex items-center space-x-2">
              <Send className="w-4 h-4 text-emerald-400" />
              <h3 className="text-xs font-semibold text-[#ececec]">
                Observed Network Enforcement
              </h3>
            </div>
            <span className="text-[11px] text-emerald-400 font-medium">
              {enf?.verified ? 'Verified' : 'Recorded'}
            </span>
          </div>

          <div className="divide-y divide-white/5 text-xs">
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Outcome</span>
              <span className="text-[#ececec] font-mono">
                {enf?.enforcement_status || detail.enforcement_status || '—'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Verification</span>
              <span className="text-emerald-400 font-medium">
                {enf?.verified ? 'Verified by Receipt' : 'Recorded'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Executed At</span>
              <span className="text-[#ececec] font-mono">
                {enf?.executed_at ? enf.executed_at.replace('T', ' ').slice(0, 19) : '—'}
              </span>
            </div>
            <div className="py-2 flex items-center justify-between gap-2">
              <span className="text-[#9b9b9b]">Correlation ID</span>
              <span className="text-[#ececec] font-mono truncate">
                <SafeText content={detail.correlation_id} />
              </span>
            </div>
            {enf?.error_detail && (
              <div className="py-2 text-rose-300 font-mono text-[11px]">
                Error: {enf.error_detail}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Findings & Evidence Cards (Screenshot 2 Style) */}
      <div className="bg-[#171717] border border-white/10 rounded-2xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <FileSearch className="w-4 h-4 text-[#9b9b9b]" />
            <h3 className="text-sm font-semibold text-[#ececec]">
              Detection Findings ({findingsCount})
            </h3>
          </div>
          <span className="text-xs text-[#9b9b9b]">
            {findingsCount === 0 ? 'Clean' : 'Redacted excerpts only'}
          </span>
        </div>

        {!detail.findings || detail.findings.length === 0 ? (
          <div className="p-6 bg-[#111111] border border-white/10 rounded-xl text-xs text-[#7a7a7a] text-center">
            No policy or sensitive-content findings detected for this request.
          </div>
        ) : (
          <div className="space-y-3">
            {detail.findings.map((f, i) => (
              <div
                key={i}
                data-testid={`finding-${f.rule_id}`}
                className="p-4 bg-[#111111] border border-white/10 rounded-xl space-y-3"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center flex-wrap gap-2">
                    <span className="font-mono text-xs font-semibold text-[#ececec] bg-[#212121] border border-white/10 px-2 py-0.5 rounded">
                      {f.rule_id}
                    </span>
                    <span className="text-xs font-medium text-[#ececec] capitalize">
                      {f.category.replace(/_/g, ' ')}
                    </span>
                    <span className="text-[11px] text-[#7a7a7a]">
                      via {f.detector_name} (v{f.detector_version})
                    </span>
                  </div>

                  <div className="flex items-center space-x-2.5 text-xs">
                    <span className="text-[#9b9b9b] font-mono">
                      {(f.confidence * 100).toFixed(0)}% confidence
                    </span>
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full bg-rose-500/10 text-rose-300 border border-rose-500/25 capitalize">
                      <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                      {f.severity}
                    </span>
                  </div>
                </div>

                {f.redacted_evidence && (
                  <div className="bg-[#0a0a0a] border border-white/10 rounded-lg overflow-hidden">
                    <div className="px-3 py-1.5 bg-[#141414] border-b border-white/5 flex items-center justify-between text-[11px] text-[#9b9b9b]">
                      <span>Redacted Evidence</span>
                      <span className="font-mono text-[10px] text-[#7a7a7a]">
                        Sensitive data masked
                      </span>
                    </div>
                    <div className="p-3">
                      <SafeText content={f.redacted_evidence} isSecretOrEvidence={true} />
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
