import React, { useState, useEffect, useCallback } from 'react';
import type {
  EnforcementStatus,
  EventQueryParams,
  EventSummary,
  InspectionStatus,
  PolicyDecision,
} from '../types';
import { fetchEvents } from '../api/client';
import { DecisionBadge, EnforcementBadge } from '../components/Badges';
import { SafeText } from '../components/SafeText';
import { LoadingSkeleton, EmptyState, ErrorAlert } from '../components/States';
import {
  Search,
  SlidersHorizontal,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  ArrowRight,
  Clock,
} from 'lucide-react';

interface EventsPageProps {
  onSelectEvent: (eventId: string) => void;
}

export const EventsPage: React.FC<EventsPageProps> = ({ onSelectEvent }) => {
  const [events, setEvents] = useState<EventSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showMoreFilters, setShowMoreFilters] = useState(false);

  // Filters & Pagination state
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [decisionFilter, setDecisionFilter] = useState<PolicyDecision | ''>('');
  const [enforcementFilter, setEnforcementFilter] = useState<EnforcementStatus | ''>('');
  const [inspectionFilter, setInspectionFilter] = useState<InspectionStatus | ''>('');
  const [hostSearch, setHostSearch] = useState('');
  const [correlationSearch, setCorrelationSearch] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params: EventQueryParams = {
        limit,
        offset,
        policy_decision: decisionFilter,
        enforcement_status: enforcementFilter,
        inspection_status: inspectionFilter,
        destination_host: hostSearch.trim() || undefined,
        correlation_id: correlationSearch.trim() || undefined,
        sort_by: 'timestamp_utc',
        sort_order: 'desc',
      };
      const res = await fetchEvents(params);
      setEvents(res.events);
      setTotal(res.total);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unknown error fetching events';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, [limit, offset, decisionFilter, enforcementFilter, inspectionFilter, hostSearch, correlationSearch]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleResetFilters = () => {
    setDecisionFilter('');
    setEnforcementFilter('');
    setInspectionFilter('');
    setHostSearch('');
    setCorrelationSearch('');
    setOffset(0);
  };

  const hasActiveFilters = Boolean(
    decisionFilter || enforcementFilter || inspectionFilter || hostSearch || correlationSearch
  );
  const totalPages = Math.ceil(total / limit) || 1;
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-[#ececec]">Activity Log</h1>
          <p className="text-xs text-[#9b9b9b]">
            {total} {total === 1 ? 'request' : 'requests'} recorded
          </p>
        </div>
        <button
          onClick={loadData}
          disabled={loading}
          className="inline-flex items-center px-3 py-1.5 text-xs font-medium bg-[#171717] hover:bg-[#212121] text-[#ececec] rounded-lg border border-white/10 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Compact Filter Bar */}
      <div className="p-3 bg-[#171717] border border-white/10 rounded-xl space-y-3">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
          <div className="relative flex-1">
            <input
              type="text"
              aria-label="Filter by Destination Host"
              placeholder="Search destination..."
              value={hostSearch}
              onChange={(e) => {
                setHostSearch(e.target.value);
                setOffset(0);
              }}
              className="w-full bg-[#212121] border border-white/10 rounded-lg pl-8 pr-3 py-1.5 text-xs text-[#ececec] placeholder-[#7a7a7a] focus:outline-none focus:border-white/25"
            />
            <Search className="w-3.5 h-3.5 text-[#7a7a7a] absolute left-2.5 top-2" />
          </div>

          <select
            aria-label="Filter by Policy Decision"
            value={decisionFilter}
            onChange={(e) => {
              setDecisionFilter(e.target.value as PolicyDecision | '');
              setOffset(0);
            }}
            className="bg-[#212121] border border-white/10 rounded-lg px-3 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
          >
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="WARN">WARN</option>
            <option value="BLOCK">BLOCK</option>
            <option value="ESCALATE">ESCALATE</option>
          </select>

          <button
            type="button"
            onClick={() => setShowMoreFilters((v) => !v)}
            className={`inline-flex items-center justify-center px-3 py-1.5 rounded-lg text-xs border transition-colors ${
              showMoreFilters || enforcementFilter || inspectionFilter || correlationSearch
                ? 'bg-[#2a2a2a] text-white border-white/20'
                : 'bg-[#212121] text-[#9b9b9b] hover:text-[#ececec] border-white/10'
            }`}
          >
            <SlidersHorizontal className="w-3.5 h-3.5 mr-1.5" />
            More Filters
          </button>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={handleResetFilters}
              className="px-2.5 py-1.5 text-xs text-[#9b9b9b] hover:text-white"
            >
              Reset
            </button>
          )}
        </div>

        {showMoreFilters && (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-2.5 border-t border-white/10">
            <div>
              <label className="block text-[11px] text-[#9b9b9b] mb-1">Outcome</label>
              <select
                aria-label="Filter by Enforcement Status"
                value={enforcementFilter}
                onChange={(e) => {
                  setEnforcementFilter(e.target.value as EnforcementStatus | '');
                  setOffset(0);
                }}
                className="w-full bg-[#212121] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              >
                <option value="">All Outcomes</option>
                <option value="forwarded">forwarded</option>
                <option value="forwarded_with_warning">forwarded_with_warning</option>
                <option value="blocked">blocked</option>
                <option value="escalated">escalated</option>
                <option value="warning_returned">warning_returned</option>
                <option value="enforcement_failed">enforcement_failed</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-[#9b9b9b] mb-1">Inspection</label>
              <select
                aria-label="Filter by Inspection Status"
                value={inspectionFilter}
                onChange={(e) => {
                  setInspectionFilter(e.target.value as InspectionStatus | '');
                  setOffset(0);
                }}
                className="w-full bg-[#212121] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              >
                <option value="">All Statuses</option>
                <option value="inspected">inspected</option>
                <option value="metadata_only">metadata_only</option>
                <option value="unsupported_content_type">unsupported_content_type</option>
                <option value="unsupported_protocol">unsupported_protocol</option>
                <option value="body_too_large">body_too_large</option>
                <option value="extraction_failed">extraction_failed</option>
                <option value="analysis_unavailable">analysis_unavailable</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-[#9b9b9b] mb-1">Request ID</label>
              <input
                type="text"
                aria-label="Filter by Correlation ID"
                placeholder="Search ID..."
                value={correlationSearch}
                onChange={(e) => {
                  setCorrelationSearch(e.target.value);
                  setOffset(0);
                }}
                className="w-full bg-[#212121] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              />
            </div>
          </div>
        )}
      </div>

      {/* Main Content Area */}
      {error && <ErrorAlert message={error} onRetry={loadData} />}

      {loading ? (
        <LoadingSkeleton rows={6} />
      ) : events.length === 0 ? (
        <EmptyState onRefresh={loadData} />
      ) : (
        <div className="bg-[#171717] border border-white/10 rounded-2xl p-4 space-y-2.5">
          {/* Clean Card List (No wide horizontal overflow) */}
          <div className="space-y-2">
            {events.map((ev) => (
              <div
                key={ev.event_id}
                data-testid={`event-row-${ev.event_id}`}
                onClick={() => onSelectEvent(ev.event_id)}
                className="p-3.5 bg-[#111111] border border-white/10 hover:border-white/25 rounded-xl transition-colors cursor-pointer flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                {/* Left: Destination & Time / Session */}
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center flex-wrap gap-2">
                    <span className="text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-[#212121] border border-white/10 text-[#9b9b9b]">
                      {ev.method}
                    </span>
                    <SafeText
                      content={ev.destination_host}
                      className="text-sm font-medium text-[#ececec] font-sans"
                    />
                  </div>
                  <div className="flex items-center flex-wrap gap-x-3 gap-y-1 text-[11px] text-[#7a7a7a]">
                    <span className="inline-flex items-center font-mono">
                      <Clock className="w-3 h-3 mr-1" />
                      {ev.timestamp_utc ? ev.timestamp_utc.replace('T', ' ').slice(0, 19) : '—'}
                    </span>
                    {ev.pseudonymous_session_id && (
                      <span className="font-mono text-[#9b9b9b] bg-[#1a1a1a] px-1.5 py-0.5 rounded border border-white/5">
                        {ev.pseudonymous_session_id}
                      </span>
                    )}
                  </div>
                </div>

                {/* Right: Decision, Outcome, Risk & Inspect Button together */}
                <div className="flex items-center flex-wrap gap-2 shrink-0">
                  <DecisionBadge decision={ev.policy_decision} />
                  <EnforcementBadge status={ev.enforcement_status} />
                  {ev.risk_score !== null && ev.risk_score !== undefined && (
                    <span className="text-[11px] font-mono text-[#9b9b9b] bg-[#1a1a1a] border border-white/10 px-2 py-0.5 rounded">
                      Risk {ev.risk_score.toFixed(0)}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectEvent(ev.event_id);
                    }}
                    className="inline-flex items-center text-xs font-medium text-[#0d0d0d] bg-[#ececec] hover:bg-white px-3 py-1.5 rounded-lg transition-colors ml-1"
                  >
                    Inspect
                    <ArrowRight className="w-3.5 h-3.5 ml-1" />
                  </button>
                </div>
              </div>
            ))}
          </div>

          {/* Pagination Footer */}
          <div className="pt-2 border-t border-white/10 flex flex-col sm:flex-row items-center justify-between text-xs text-[#9b9b9b] gap-3">
            <div className="flex items-center space-x-2">
              <span>
                Showing{' '}
                <strong className="text-[#ececec]">
                  {total === 0 ? 0 : offset + 1}
                </strong>
                –
                <strong className="text-[#ececec]">
                  {Math.min(offset + limit, total)}
                </strong>{' '}
                of <strong className="text-[#ececec]">{total}</strong>
              </span>

              <select
                aria-label="Events per page"
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setOffset(0);
                }}
                className="bg-[#212121] border border-white/10 rounded-lg px-2 py-0.5 text-xs text-[#ececec]"
              >
                <option value={10}>10 / page</option>
                <option value={25}>25 / page</option>
                <option value={50}>50 / page</option>
                <option value={100}>100 / page</option>
              </select>
            </div>

            <div className="flex items-center space-x-2">
              <span className="text-[#7a7a7a]">
                Page {currentPage} of {totalPages}
              </span>
              <button
                onClick={() => setOffset(Math.max(0, offset - limit))}
                disabled={offset === 0}
                aria-label="Previous Page"
                className="p-1.5 rounded-lg bg-[#212121] hover:bg-[#2a2a2a] text-[#ececec] border border-white/10 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                onClick={() => setOffset(offset + limit)}
                disabled={offset + limit >= total}
                aria-label="Next Page"
                className="p-1.5 rounded-lg bg-[#212121] hover:bg-[#2a2a2a] text-[#ececec] border border-white/10 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
