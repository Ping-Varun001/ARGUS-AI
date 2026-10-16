import React, { useState, useEffect, useCallback } from 'react';
import type {
  EnforcementStatus,
  EventQueryParams,
  EventSummary,
  InspectionStatus,
  PolicyDecision,
} from '../types';
import { fetchEvents } from '../api/client';
import { DecisionBadge, EnforcementBadge, InspectionBadge, RiskScoreBadge } from '../components/Badges';
import { SafeText } from '../components/SafeText';
import { LoadingSkeleton, EmptyState, ErrorAlert } from '../components/States';
import { Search, Filter, RefreshCw, ChevronLeft, ChevronRight, ExternalLink } from 'lucide-react';

interface EventsPageProps {
  onSelectEvent: (eventId: string) => void;
}

export const EventsPage: React.FC<EventsPageProps> = ({ onSelectEvent }) => {
  const [events, setEvents] = useState<EventSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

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

  const totalPages = Math.ceil(total / limit) || 1;
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <div className="space-y-6">
      {/* Principle Callout */}
      <div className="p-3 bg-gray-900/60 border border-indigo-900/40 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between text-xs text-gray-300 gap-2">
        <div className="flex items-center space-x-2">
          <span className="font-bold text-indigo-400 uppercase tracking-wider text-[11px] bg-indigo-950 px-2 py-0.5 rounded border border-indigo-800">
            Tripartite Status
          </span>
          <span>
            Every event distinctly tracks <strong>Policy Decision</strong>,{' '}
            <strong>Inspection Status</strong>, and <strong>Enforcement Outcome</strong>.
          </span>
        </div>
        <button
          onClick={loadData}
          disabled={loading}
          className="inline-flex items-center px-2.5 py-1 text-xs font-medium bg-gray-800 hover:bg-gray-750 text-gray-300 rounded border border-gray-700 transition-colors self-end sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 mr-1 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Filters Toolbar */}
      <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-1.5 text-xs font-semibold text-gray-200">
            <Filter className="w-3.5 h-3.5 text-indigo-400" />
            <span>Event Filters</span>
          </div>
          {(decisionFilter || enforcementFilter || inspectionFilter || hostSearch || correlationSearch) && (
            <button
              onClick={handleResetFilters}
              className="text-xs text-indigo-400 hover:text-indigo-300 underline font-medium"
            >
              Reset Filters
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {/* Decision Filter */}
          <div>
            <label className="block text-[11px] font-medium text-gray-400 mb-1">
              Policy Decision
            </label>
            <select
              aria-label="Filter by Policy Decision"
              value={decisionFilter}
              onChange={(e) => {
                setDecisionFilter(e.target.value as PolicyDecision | '');
                setOffset(0);
              }}
              className="w-full bg-gray-950 border border-gray-800 rounded px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-indigo-500 font-mono"
            >
              <option value="">All Decisions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="WARN">WARN</option>
              <option value="BLOCK">BLOCK</option>
              <option value="ESCALATE">ESCALATE</option>
            </select>
          </div>

          {/* Enforcement Filter */}
          <div>
            <label className="block text-[11px] font-medium text-gray-400 mb-1">
              Enforcement Outcome
            </label>
            <select
              aria-label="Filter by Enforcement Status"
              value={enforcementFilter}
              onChange={(e) => {
                setEnforcementFilter(e.target.value as EnforcementStatus | '');
                setOffset(0);
              }}
              className="w-full bg-gray-950 border border-gray-800 rounded px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-indigo-500 font-mono"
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

          {/* Inspection Status Filter */}
          <div>
            <label className="block text-[11px] font-medium text-gray-400 mb-1">
              Inspection Status
            </label>
            <select
              aria-label="Filter by Inspection Status"
              value={inspectionFilter}
              onChange={(e) => {
                setInspectionFilter(e.target.value as InspectionStatus | '');
                setOffset(0);
              }}
              className="w-full bg-gray-950 border border-gray-800 rounded px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-indigo-500 font-mono"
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

          {/* Host Search */}
          <div>
            <label className="block text-[11px] font-medium text-gray-400 mb-1">
              Destination Host
            </label>
            <div className="relative">
              <input
                type="text"
                aria-label="Filter by Destination Host"
                placeholder="e.g. api.corp.internal"
                value={hostSearch}
                onChange={(e) => {
                  setHostSearch(e.target.value);
                  setOffset(0);
                }}
                className="w-full bg-gray-950 border border-gray-800 rounded pl-7 pr-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-indigo-500 font-mono"
              />
              <Search className="w-3.5 h-3.5 text-gray-500 absolute left-2 top-2" />
            </div>
          </div>

          {/* Correlation ID Search */}
          <div>
            <label className="block text-[11px] font-medium text-gray-400 mb-1">
              Correlation ID
            </label>
            <input
              type="text"
              aria-label="Filter by Correlation ID"
              placeholder="corr-uuid..."
              value={correlationSearch}
              onChange={(e) => {
                setCorrelationSearch(e.target.value);
                setOffset(0);
              }}
              className="w-full bg-gray-950 border border-gray-800 rounded px-2.5 py-1.5 text-xs text-gray-200 focus:outline-none focus:border-indigo-500 font-mono"
            />
          </div>
        </div>
      </div>

      {/* Main Content Area */}
      {error && <ErrorAlert message={error} onRetry={loadData} />}

      {loading ? (
        <LoadingSkeleton rows={8} />
      ) : events.length === 0 ? (
        <EmptyState onRefresh={loadData} />
      ) : (
        <div className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden shadow-lg">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-800 text-left text-xs">
              <thead className="bg-gray-950/80 text-gray-400 uppercase tracking-wider font-semibold font-mono text-[11px]">
                <tr>
                  <th className="px-4 py-3">Timestamp (UTC)</th>
                  <th className="px-4 py-3">Destination</th>
                  <th className="px-4 py-3">Inspection</th>
                  <th className="px-4 py-3">Pseudonymous Session</th>
                  <th className="px-4 py-3">Decision</th>
                  <th className="px-4 py-3">Enforced Outcome</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800/60 font-mono">
                {events.map((ev) => (
                  <tr
                    key={ev.event_id}
                    data-testid={`event-row-${ev.event_id}`}
                    className="hover:bg-gray-850/60 transition-colors"
                  >
                    {/* Timestamp */}
                    <td className="px-4 py-3 text-gray-400 whitespace-nowrap text-xs">
                      {ev.timestamp_utc ? ev.timestamp_utc.replace('T', ' ').slice(0, 19) : '—'}
                    </td>

                    {/* Method & Destination */}
                    <td className="px-4 py-3 text-gray-200 whitespace-nowrap">
                      <div className="flex items-center space-x-1.5">
                        <span className="font-bold text-[10px] bg-gray-800 px-1.5 py-0.5 rounded text-gray-300">
                          {ev.method}
                        </span>
                        <SafeText content={ev.destination_host} className="font-semibold text-gray-200" />
                        <span className="text-gray-500 text-[10px]">:{ev.destination_port}</span>
                      </div>
                      <div className="text-[11px] text-gray-500 truncate max-w-xs">
                        <SafeText content={ev.sanitized_path} />
                      </div>
                    </td>

                    {/* Inspection Status */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      <InspectionBadge status={ev.inspection_status} />
                    </td>

                    {/* Pseudonymous Session ID */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      {ev.pseudonymous_session_id ? (
                        <span className="font-mono text-xs text-indigo-300 bg-indigo-950/60 border border-indigo-900/60 px-1.5 py-0.5 rounded">
                          {ev.pseudonymous_session_id}
                        </span>
                      ) : (
                        <span className="text-gray-600 italic">None</span>
                      )}
                    </td>

                    {/* Policy Decision */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      <DecisionBadge decision={ev.policy_decision} />
                    </td>

                    {/* Observed Enforcement */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      <EnforcementBadge status={ev.enforcement_status} />
                    </td>

                    {/* Risk Score */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      <RiskScoreBadge score={ev.risk_score} level={ev.risk_level} />
                    </td>

                    {/* Detail Action */}
                    <td className="px-4 py-3 whitespace-nowrap text-right">
                      <button
                        onClick={() => onSelectEvent(ev.event_id)}
                        className="inline-flex items-center text-xs font-medium text-indigo-400 hover:text-indigo-300 bg-indigo-950/40 hover:bg-indigo-950/80 px-2.5 py-1 rounded border border-indigo-900/60 transition-colors"
                      >
                        Inspect
                        <ExternalLink className="w-3 h-3 ml-1" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <div className="px-4 py-3 bg-gray-950/80 border-t border-gray-800 flex flex-col sm:flex-row items-center justify-between text-xs text-gray-400 gap-3">
            <div className="flex items-center space-x-2">
              <span>
                Showing{' '}
                <strong className="text-gray-200">
                  {total === 0 ? 0 : offset + 1}
                </strong>{' '}
                to{' '}
                <strong className="text-gray-200">
                  {Math.min(offset + limit, total)}
                </strong>{' '}
                of <strong className="text-gray-200">{total}</strong> events
              </span>

              <select
                aria-label="Events per page"
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setOffset(0);
                }}
                className="bg-gray-900 border border-gray-800 rounded px-2 py-0.5 text-xs text-gray-300 font-mono ml-2"
              >
                <option value={10}>10 / page</option>
                <option value={25}>25 / page</option>
                <option value={50}>50 / page</option>
                <option value={100}>100 / page</option>
              </select>
            </div>

            <div className="flex items-center space-x-2">
              <span className="text-gray-500">
                Page {currentPage} of {totalPages}
              </span>
              <button
                onClick={() => setOffset(Math.max(0, offset - limit))}
                disabled={offset === 0}
                aria-label="Previous Page"
                className="p-1.5 rounded bg-gray-900 hover:bg-gray-800 text-gray-300 border border-gray-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                onClick={() => setOffset(offset + limit)}
                disabled={offset + limit >= total}
                aria-label="Next Page"
                className="p-1.5 rounded bg-gray-900 hover:bg-gray-800 text-gray-300 border border-gray-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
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
