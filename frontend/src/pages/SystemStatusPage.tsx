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
        <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg">
          <div className="flex items-center justify-between text-xs text-gray-400 mb-1">
            <span>Gateway Service</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-lg font-bold text-gray-100 font-mono capitalize">
            {status.status}
          </div>
          <div className="text-[11px] text-emerald-400 mt-1 flex items-center">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 mr-1.5"></span>
            Liveness & Readiness Passing
          </div>
        </div>

        <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg">
          <div className="flex items-center justify-between text-xs text-gray-400 mb-1">
            <span>Audit Database</span>
            <Database className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-lg font-bold text-gray-100 font-mono">
            {status.database_connected ? 'Connected' : 'Offline'}
          </div>
          <div className="text-[11px] text-gray-400 mt-1 font-mono">
            {status.total_persisted_events} events persisted
          </div>
        </div>

        <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg">
          <div className="flex items-center justify-between text-xs text-gray-400 mb-1">
            <span>Multi-Agent Pipeline</span>
            <Server className="w-4 h-4 text-purple-400" />
          </div>
          <div className="text-lg font-bold text-gray-100 font-mono">
            {status.registered_agents_count} Agents
          </div>
          <div className="text-[11px] text-gray-400 mt-1">
            Fixed 5-stage staged pipeline
          </div>
        </div>

        <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg">
          <div className="flex items-center justify-between text-xs text-gray-400 mb-1">
            <span>Environment</span>
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-lg font-bold text-gray-100 font-mono uppercase">
            {status.environment}
          </div>
          <div className="text-[11px] text-gray-400 mt-1 font-mono">
            UTC: {status.timestamp_utc ? status.timestamp_utc.slice(11, 19) : '—'}
          </div>
        </div>
      </div>

      {/* Agent Pipeline Readiness Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden shadow">
        <div className="px-4 py-3 bg-gray-950 border-b border-gray-800 flex items-center justify-between">
          <span className="text-xs font-semibold text-gray-200 font-mono">
            Registered Pipeline Agents ({status.registered_agents.length})
          </span>
          <span className="text-[11px] text-gray-400 font-mono">
            All agents instantiated at startup
          </span>
        </div>

        <div className="divide-y divide-gray-800">
          {status.registered_agents.map((agent) => (
            <div
              key={agent.name}
              className="px-4 py-3 flex items-center justify-between text-xs hover:bg-gray-850/50"
            >
              <div className="flex items-center space-x-3">
                <span className="font-mono text-xs font-bold text-indigo-400 bg-indigo-950 px-2 py-0.5 rounded border border-indigo-900/60">
                  Stage {agent.stage}
                </span>
                <span className="font-semibold text-gray-200 font-mono">{agent.name}</span>
                {agent.is_optional && (
                  <span className="text-[10px] text-gray-500 border border-gray-800 px-1.5 py-0.2 rounded font-mono">
                    optional
                  </span>
                )}
              </div>

              <div>
                {agent.status === 'configured' ? (
                  <span className="inline-flex items-center text-[11px] font-semibold text-emerald-300 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/60">
                    <CheckCircle2 className="w-3 h-3 mr-1 text-emerald-400" />
                    Configured & Ready
                  </span>
                ) : (
                  <span className="inline-flex items-center text-[11px] font-medium text-gray-400 bg-gray-800 px-2 py-0.5 rounded border border-gray-700">
                    <AlertCircle className="w-3 h-3 mr-1 text-gray-400" />
                    Unconfigured (Disabled)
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
