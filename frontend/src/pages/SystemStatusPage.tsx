import React, { useState, useEffect } from 'react';
import type { SystemStatus } from '../types';
import { fetchSystemStatus } from '../api/client';
import { LoadingSkeleton, ErrorAlert } from '../components/States';
import { Activity, Database, CheckCircle2, ShieldCheck, Server, AlertCircle } from 'lucide-react';

export const SystemStatusPage: React.FC = () => {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let isMounted = true;
    setLoading(true);

    fetchSystemStatus()
      .then((data) => {
        if (isMounted) setStatus(data);
      })
      .catch((err: unknown) => {
        if (isMounted) {
          const msg = err instanceof Error ? err.message : 'Failed to fetch system status';
          setError(msg);
        }
      })
      .finally(() => {
        if (isMounted) setLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, []);

  if (loading) {
    return <LoadingSkeleton rows={6} />;
  }

  if (error || !status) {
    return <ErrorAlert message={error || 'Failed to load system status'} onRetry={() => window.location.reload()} />;
  }

  return (
    <div className="space-y-6" data-testid="system-status-view">
      {/* Overview Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 bg-[#171717] border border-white/10 rounded-xl">
          <div className="flex items-center justify-between text-xs text-[#9b9b9b] mb-1">
            <span>Gateway Service</span>
            <Activity
              className={`w-4 h-4 ${
                status.gateway_available === false ? 'text-rose-400' : 'text-emerald-400'
              }`}
            />
          </div>
          <div className="text-lg font-semibold text-[#ececec] capitalize">
            {status.gateway_available === false ? 'unavailable' : status.status}
          </div>
          <div
            className={`text-[11px] mt-1 flex items-center ${
              status.gateway_available === false ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full mr-1.5 ${
                status.gateway_available === false ? 'bg-rose-400' : 'bg-emerald-400'
              }`}
            ></span>
            {status.gateway_available === false
              ? `Offline (:${status.gateway_port ?? 8082})`
              : status.gateway_available === true
              ? `Online (:${status.gateway_port ?? 8082})`
              : 'Liveness & Readiness Passing'}
          </div>
        </div>

        <div className="p-4 bg-[#171717] border border-white/10 rounded-xl">
          <div className="flex items-center justify-between text-xs text-[#9b9b9b] mb-1">
            <span>Database</span>
            <Database className="w-4 h-4 text-[#9b9b9b]" />
          </div>
          <div className="text-lg font-semibold text-[#ececec]">
            {status.database_connected ? 'Connected' : 'Offline'}
          </div>
          <div className="text-[11px] text-[#9b9b9b] mt-1">
            {status.total_persisted_events} events persisted
          </div>
        </div>

        <div className="p-4 bg-[#171717] border border-white/10 rounded-xl">
          <div className="flex items-center justify-between text-xs text-[#9b9b9b] mb-1">
            <span>Analysis Checks</span>
            <Server className="w-4 h-4 text-[#9b9b9b]" />
          </div>
          <div className="text-lg font-semibold text-[#ececec]">
            {status.registered_agents_count} Agents
          </div>
          <div className="text-[11px] text-[#9b9b9b] mt-1">
            Active on gateway
          </div>
        </div>

        <div className="p-4 bg-[#171717] border border-white/10 rounded-xl">
          <div className="flex items-center justify-between text-xs text-[#9b9b9b] mb-1">
            <span>Environment</span>
            <ShieldCheck className="w-4 h-4 text-[#9b9b9b]" />
          </div>
          <div className="text-lg font-semibold text-[#ececec] uppercase">
            {status.environment}
          </div>
          <div className="text-[11px] text-[#9b9b9b] mt-1 font-mono">
            {status.timestamp_utc ? status.timestamp_utc.slice(11, 19) + ' UTC' : '—'}
          </div>
        </div>
      </div>

      {/* Agent Pipeline Readiness Table */}
      <div className="bg-[#171717] border border-white/10 rounded-xl overflow-hidden">
        <div className="px-4 py-3 bg-[#141414] border-b border-white/10 flex items-center justify-between">
          <span className="text-xs font-semibold text-[#ececec]">
            Active Components ({status.registered_agents.length})
          </span>
        </div>

        <div className="divide-y divide-white/5">
          {status.registered_agents.map((agent) => (
            <div
              key={agent.name}
              className="px-4 py-3 flex items-center justify-between text-xs hover:bg-[#212121]/60"
            >
              <div className="flex items-center space-x-3">
                <span className="text-[11px] font-medium text-[#9b9b9b] bg-[#212121] px-2 py-0.5 rounded border border-white/10">
                  Stage {agent.stage}
                </span>
                <span className="font-medium text-[#ececec]">{agent.name}</span>
                {agent.is_optional && (
                  <span className="text-[10px] text-[#7a7a7a] border border-white/10 px-1.5 py-0.2 rounded">
                    optional
                  </span>
                )}
              </div>

              <div>
                {agent.status === 'configured' ? (
                  <span className="inline-flex items-center text-[11px] font-medium text-emerald-300 bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/25">
                    <CheckCircle2 className="w-3 h-3 mr-1 text-emerald-400" />
                    Ready
                  </span>
                ) : (
                  <span className="inline-flex items-center text-[11px] font-medium text-[#9b9b9b] bg-[#212121] px-2 py-0.5 rounded border border-white/10">
                    <AlertCircle className="w-3 h-3 mr-1 text-[#7a7a7a]" />
                    Disabled
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
