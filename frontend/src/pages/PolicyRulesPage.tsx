import React, { useState, useEffect } from 'react';
import type { PolicyConfig } from '../types';
import { fetchPolicyConfig } from '../api/client';
import { DecisionBadge } from '../components/Badges';
import { LoadingSkeleton, ErrorAlert } from '../components/States';
import { Lock, Layers } from 'lucide-react';

export const PolicyRulesPage: React.FC = () => {
  const [config, setConfig] = useState<PolicyConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let isMounted = true;
    setLoading(true);
    fetchPolicyConfig()
      .then((data) => {
        if (isMounted) setConfig(data);
      })
      .catch((err: unknown) => {
        if (isMounted) {
          const msg = err instanceof Error ? err.message : 'Failed to fetch policy configuration';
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
    return <LoadingSkeleton rows={8} />;
  }

  if (error || !config) {
    return <ErrorAlert message={error || 'Failed to load policy rules'} onRetry={() => window.location.reload()} />;
  }

  return (
    <div className="space-y-6" data-testid="policy-rules-view">
      {/* Header */}
      <div className="p-4 bg-[#171717] border border-white/10 rounded-xl flex items-start space-x-3">
        <Lock className="w-5 h-5 text-[#9b9b9b] mt-0.5 flex-shrink-0" />
        <div className="text-xs">
          <h3 className="font-semibold text-[#ececec]">
            Active Deterministic Policy Rules (Read-Only)
          </h3>
          <p className="text-[#9b9b9b] mt-0.5">
            Security rules automatically applied to outbound traffic by the gateway.
          </p>
        </div>
      </div>

      {/* Decision Precedence Order Card */}
      <div className="p-4 bg-[#171717] border border-white/10 rounded-xl space-y-3">
        <div className="flex items-center space-x-2 text-sm font-semibold text-[#ececec] border-b border-white/10 pb-2">
          <Layers className="w-4 h-4 text-[#9b9b9b]" />
          <span>Deterministic Decision Precedence Table</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
          <div className="p-3 bg-[#212121] rounded-lg border border-white/10">
            <span className="text-rose-400 font-semibold block mb-1">Errors</span>
            <span className="text-[#9b9b9b]">Unavailable checks fail safely according to policy.</span>
          </div>
          <div className="p-3 bg-[#212121] rounded-lg border border-white/10">
            <span className="text-orange-400 font-semibold block mb-1">Unreadable Files</span>
            <span className="text-[#9b9b9b]">Corrupt or uninspected files are held for review.</span>
          </div>
          <div className="p-3 bg-[#212121] rounded-lg border border-white/10">
            <span className="text-rose-400 font-semibold block mb-1">Mandatory Rules</span>
            <span className="text-[#9b9b9b]">Secrets or blocked sites are always stopped.</span>
          </div>
          <div className="p-3 bg-[#212121] rounded-lg border border-white/10">
            <span className="text-emerald-400 font-semibold block mb-1">Safe Traffic</span>
            <span className="text-[#9b9b9b]">Clean requests with low risk are allowed through.</span>
          </div>
        </div>
      </div>

      {/* Policy Rules Table */}
      <div className="bg-[#171717] border border-white/10 rounded-xl overflow-hidden">
        <div className="px-4 py-3 bg-[#141414] border-b border-white/10 flex items-center justify-between">
          <span className="text-xs font-semibold text-[#ececec]">
            Active Rules ({config.rules.length})
          </span>
          <span className="text-[11px] text-[#9b9b9b]">
            v{config.schema_version}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-white/10 text-left text-xs">
            <thead className="bg-[#141414] text-[#9b9b9b] text-[11px] uppercase">
              <tr>
                <th className="px-4 py-2.5">Rule</th>
                <th className="px-4 py-2.5">Description</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {config.rules.map((r) => (
                <tr key={r.rule_id} className="hover:bg-[#212121]/60">
                  <td className="px-4 py-3 font-mono font-semibold text-[#ececec] whitespace-nowrap">
                    {r.rule_id}
                  </td>
                  <td className="px-4 py-3 text-[#ececec]">
                    <div className="font-medium text-xs">{r.name}</div>
                    <div className="text-[11px] text-[#9b9b9b]">{r.description}</div>
                  </td>
                  <td className="px-4 py-3 text-[#b4b4b4] whitespace-nowrap">
                    {r.category}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <DecisionBadge decision={r.action} />
                  </td>
                  <td className="px-4 py-3 text-[#9b9b9b] uppercase text-[10px] font-semibold whitespace-nowrap">
                    {r.severity}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
