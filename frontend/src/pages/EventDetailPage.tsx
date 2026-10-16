import React, { useState, useEffect } from 'react';
import type { EventDetail } from '../types';
import { fetchEventDetail } from '../api/client';
import { DecisionBadge, EnforcementBadge, InspectionBadge, RiskScoreBadge } from '../components/Badges';
import { SafeText } from '../components/SafeText';
import { AgentStatusMatrix } from '../components/AgentStatusMatrix';
import { LoadingSkeleton, ErrorAlert } from '../components/States';
import {
  ArrowLeft,
  Shield,
  Send,
  Fingerprint,
  Info,
  Clock,
  Layers,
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
          className="inline-flex items-center text-xs text-gray-400 hover:text-white"
        >
          <ArrowLeft className="w-4 h-4 mr-1" />
          Back to Events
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
          className="inline-flex items-center text-xs text-gray-400 hover:text-white"
        >
          <ArrowLeft className="w-4 h-4 mr-1" />
          Back to Events
        </button>
        <ErrorAlert message={error || 'Event not found'} onRetry={() => window.location.reload()} />
      </div>
    );
  }

  const pol = detail.policy_decision;
  const enf = detail.enforcement_result;

  return (
    <div className="space-y-6" data-testid="event-detail-view">
      {/* Navigation header */}
      <div className="flex items-center justify-between">
        <button
          onClick={onBack}
          className="inline-flex items-center text-xs font-semibold text-indigo-400 hover:text-indigo-300 bg-gray-900 border border-gray-800 px-3 py-1.5 rounded transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5 mr-1.5" />
          Back to Event List
        </button>

        <div className="flex items-center space-x-2 text-xs font-mono text-gray-400">
          <span>Event ID:</span>
          <span className="text-gray-200 bg-gray-900 px-2 py-0.5 rounded border border-gray-800">
            {detail.event_id}
          </span>
        </div>
      </div>

      {/* Hero Summary Card */}
      <div className="p-5 bg-gray-900 border border-gray-800 rounded-lg shadow-md space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-gray-800 pb-4">
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-base font-bold text-gray-100 font-mono">
                {detail.method} {detail.destination_host}:{detail.destination_port}
              </span>
              <span className="text-xs font-mono uppercase bg-gray-800 px-2 py-0.5 rounded text-gray-300">
                {detail.scheme}
              </span>
            </div>
            <p className="text-xs font-mono text-gray-400 mt-1">
              Path: <SafeText content={detail.sanitized_path} />
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <InspectionBadge status={detail.inspection_status} />
            <RiskScoreBadge score={detail.risk_score} level={detail.risk_level} />
          </div>
        </div>

        {/* Identifiers and Timestamps Row */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="p-2.5 bg-gray-950/60 rounded border border-gray-800/80">
            <span className="text-gray-400 block text-[11px] mb-0.5">Correlation ID</span>
            <SafeText content={detail.correlation_id} className="text-gray-200 font-mono text-xs" />
          </div>

          <div className="p-2.5 bg-gray-950/60 rounded border border-gray-800/80">
            <span className="text-gray-400 block text-[11px] mb-0.5">Timestamp (UTC)</span>
            <span className="text-gray-200 font-mono text-xs flex items-center">
              <Clock className="w-3.5 h-3.5 mr-1 text-gray-500" />
              {detail.timestamp_utc ? detail.timestamp_utc.replace('T', ' ').slice(0, 19) : '—'}
            </span>
          </div>

          <div className="p-2.5 bg-gray-950/60 rounded border border-gray-800/80">
            <span className="text-gray-400 block text-[11px] mb-0.5">Pseudonymous Session ID</span>
            {detail.pseudonymous_session_id ? (
              <span className="font-mono text-xs text-indigo-300 bg-indigo-950/60 border border-indigo-900/60 px-1.5 py-0.5 rounded">
                {detail.pseudonymous_session_id}
              </span>
            ) : (
              <span className="text-gray-500 italic">None</span>
            )}
          </div>

          <div className="p-2.5 bg-gray-950/60 rounded border border-gray-800/80">
            <span className="text-gray-400 block text-[11px] mb-0.5">Content Info</span>
            <span className="text-gray-300 font-mono text-xs">
              {detail.content_type || 'unspecified'} ({detail.content_length} bytes)
            </span>
          </div>
        </div>
      </div>

      {/* Tripartite Invariant Split: Authority vs Observed Enforcement */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Policy Decision Authority Card */}
        <div className="p-5 bg-gray-900 border border-gray-800 rounded-lg space-y-3">
          <div className="flex items-center justify-between border-b border-gray-800 pb-2">
            <div className="flex items-center space-x-2">
              <Shield className="w-4 h-4 text-indigo-400" />
              <h3 className="text-sm font-semibold text-gray-200">
                Deterministic Policy Authority
              </h3>
            </div>
            <DecisionBadge decision={detail.policy_decision?.policy_decision} />
          </div>

          <div className="space-y-2 text-xs">
            <div>
              <span className="text-gray-400 block text-[11px] font-medium">Matched Policy Rules:</span>
              {pol && pol.matched_rule_ids && pol.matched_rule_ids.length > 0 ? (
                <div className="flex flex-wrap gap-1 mt-1">
                  {pol.matched_rule_ids.map((rId) => (
                    <span
                      key={rId}
                      className="font-mono text-xs text-rose-300 bg-rose-950/60 border border-rose-900/60 px-2 py-0.5 rounded font-semibold"
                    >
                      {rId}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-gray-500 italic mt-0.5 block">
                  None (Default rule applied)
                </span>
              )}
            </div>

            <div>
              <span className="text-gray-400 block text-[11px] font-medium mt-2">Explanation Citation:</span>
              <div className="mt-1 p-2.5 bg-gray-950 border border-gray-800 rounded text-gray-300 text-xs font-sans leading-relaxed">
                {pol?.explanation || 'No explanation synthesized.'}
              </div>
            </div>

            <div className="flex items-center justify-between text-[11px] text-gray-500 pt-1 font-mono">
              <span>Policy Schema: v{pol?.policy_version || '1.0.0'}</span>
              <span>Analysis Complete: {pol?.analysis_complete ? 'Yes' : 'No'}</span>
            </div>
          </div>
        </div>

        {/* Observed Network Enforcement Card */}
        <div className="p-5 bg-gray-900 border border-gray-800 rounded-lg space-y-3">
          <div className="flex items-center justify-between border-b border-gray-800 pb-2">
            <div className="flex items-center space-x-2">
              <Send className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-gray-200">
                Observed Network Enforcement
              </h3>
            </div>
            <EnforcementBadge status={enf?.enforcement_status || detail.enforcement_status} />
          </div>

          <div className="space-y-3 text-xs">
            <div className="p-2.5 bg-gray-950/70 border border-gray-800/80 rounded flex items-start space-x-2">
              <Info className="w-4 h-4 text-indigo-400 mt-0.5 flex-shrink-0" />
              <p className="text-gray-300 text-xs leading-relaxed">
                <strong>Enforcement Invariant:</strong> Forwarding is proven only when the destination receipt log records the Request ID. Blocking is proven only when the destination receipt confirms absence after positive reachability verification.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
              <div className="p-2 bg-gray-950 rounded border border-gray-800/60">
                <span className="text-gray-500 block">Executed At</span>
                <span className="text-gray-300">
                  {enf?.executed_at ? enf.executed_at.replace('T', ' ').slice(0, 19) : '—'}
                </span>
              </div>
              <div className="p-2 bg-gray-950 rounded border border-gray-800/60">
                <span className="text-gray-500 block">Independent Verification</span>
                <span className="text-emerald-400 font-semibold">
                  {enf?.verified ? 'Verified by Receipt' : 'Recorded'}
                </span>
              </div>
            </div>

            {enf?.error_detail && (
              <div className="p-2 bg-rose-950/40 border border-rose-900/60 rounded text-rose-300 text-xs font-mono">
                Error Detail: {enf.error_detail}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 5-Stage Multi-Agent Pipeline Execution */}
      <div className="space-y-2">
        <div className="flex items-center space-x-2 text-sm font-semibold text-gray-200">
          <Layers className="w-4 h-4 text-indigo-400" />
          <span>Multi-Agent Analysis Execution</span>
        </div>
        <AgentStatusMatrix agentRuns={detail.agent_runs || []} />
      </div>

      {/* Structured Findings & Evidence */}
      <div className="space-y-2">
        <div className="flex items-center space-x-2 text-sm font-semibold text-gray-200">
          <Fingerprint className="w-4 h-4 text-indigo-400" />
          <span>Structured Findings ({detail.findings ? detail.findings.length : 0})</span>
        </div>

        {!detail.findings || detail.findings.length === 0 ? (
          <div className="p-4 bg-gray-900/40 border border-gray-800 rounded-lg text-xs text-gray-500 text-center italic">
            No threat or policy findings detected for this event.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-2.5">
            {detail.findings.map((f, i) => (
              <div
                key={i}
                data-testid={`finding-${f.rule_id}`}
                className="p-3.5 bg-gray-900 border border-gray-800 rounded-lg space-y-2"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono text-xs font-bold text-rose-300 bg-rose-950/60 border border-rose-800/60 px-2 py-0.5 rounded">
                      {f.rule_id}
                    </span>
                    <span className="text-xs text-gray-300 font-medium">
                      Category: <span className="font-mono text-indigo-300">{f.category}</span>
                    </span>
                  </div>
                  <div className="flex items-center space-x-2 text-xs font-mono">
                    <span className="text-gray-400">Confidence: {(f.confidence * 100).toFixed(0)}%</span>
                    <span className="uppercase text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-800 text-gray-300">
                      {f.severity}
                    </span>
                  </div>
                </div>

                {f.redacted_evidence && (
                  <div className="mt-1 p-2 bg-gray-950 border border-gray-800 rounded">
                    <span className="text-[10px] text-gray-500 uppercase tracking-wider block mb-0.5">
                      Redacted Evidence
                    </span>
                    <SafeText content={f.redacted_evidence} isSecretOrEvidence={true} />
                  </div>
                )}

                <div className="text-[10px] text-gray-500 font-mono flex items-center justify-between">
                  <span>Detector: {f.detector_name} (v{f.detector_version})</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
