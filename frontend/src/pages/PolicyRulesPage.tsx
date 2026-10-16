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
      {/* Read-Only Notice Header */}
      <div className="p-4 bg-indigo-950/40 border border-indigo-800/60 rounded-lg flex items-start space-x-3">
        <Lock className="w-5 h-5 text-indigo-400 mt-0.5 flex-shrink-0" />
        <div className="text-xs">
          <h3 className="font-semibold text-indigo-200">
            Active Deterministic Policy Rules (Read-Only)
          </h3>
          <p className="text-indigo-300/80 mt-0.5">
            Phase 17 reviewer view. In accordance with Section 13 of the blueprint, interactive policy authoring, schema validation, and activation rollback workflows are scoped to Phase 18.
          </p>
        </div>
      </div>

      {/* Decision Precedence Order Card */}
      <div className="p-4 bg-gray-900 border border-gray-800 rounded-lg space-y-3">
        <div className="flex items-center space-x-2 text-sm font-semibold text-gray-200 border-b border-gray-800 pb-2">
          <Layers className="w-4 h-4 text-indigo-400" />
          <span>Deterministic Decision Precedence Table (Rows 1–7)</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2 text-xs font-mono">
          <div className="p-2.5 bg-gray-950 rounded border border-gray-800/80">
            <span className="text-rose-400 font-bold block mb-1">Row 1: Internal Error</span>
            <span className="text-gray-400">Pipeline crash or timeout defers to configured failure policy (Fail-Closed default).</span>
          </div>
          <div className="p-2.5 bg-gray-950 rounded border border-gray-800/80">
            <span className="text-purple-400 font-bold block mb-1">Row 2: Extraction Failure</span>
            <span className="text-gray-400">Content uninspected/corrupt triggers ESCALATE for human analyst review.</span>
          </div>
          <div className="p-2.5 bg-gray-950 rounded border border-gray-800/80">
            <span className="text-rose-400 font-bold block mb-1">Row 3: Mandatory Match</span>
            <span className="text-gray-400">Secrets or Prohibited destinations execute unconditional BLOCK.</span>
          </div>
          <div className="p-2.5 bg-gray-950 rounded border border-gray-800/80">
            <span className="text-emerald-400 font-bold block mb-1">Row 7: Clean Traffic</span>
            <span className="text-gray-400">No rule matches and low risk score produces verified ALLOW.</span>
          </div>
        </div>
      </div>

      {/* Policy Rules Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden shadow">
        <div className="px-4 py-3 bg-gray-950 border-b border-gray-800 flex items-center justify-between">
          <span className="text-xs font-semibold text-gray-200 font-mono">
            Active Rules ({config.rules.length}) — Schema Version: {config.schema_version}
          </span>
          <span className="text-[11px] text-gray-400 font-mono">
            Immutable at Runtime
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-gray-800 text-left text-xs">
            <thead className="bg-gray-950/60 text-gray-400 font-mono text-[11px] uppercase">
              <tr>
                <th className="px-4 py-2.5">Rule ID</th>
                <th className="px-4 py-2.5">Name</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Target</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/60 font-mono">
              {config.rules.map((r) => (
                <tr key={r.rule_id} className="hover:bg-gray-850/50">
                  <td className="px-4 py-3 font-bold text-gray-200 whitespace-nowrap">
                    {r.rule_id}
                  </td>
                  <td className="px-4 py-3 text-gray-300 font-sans">
                    <div className="font-semibold text-xs">{r.name}</div>
                    <div className="text-[11px] text-gray-500">{r.description}</div>
                  </td>
                  <td className="px-4 py-3 text-indigo-300 whitespace-nowrap">
                    {r.category}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <DecisionBadge decision={r.action} />
                  </td>
                  <td className="px-4 py-3 text-gray-400 uppercase text-[10px] font-bold whitespace-nowrap">
                    {r.severity}
                  </td>
                  <td className="px-4 py-3 text-gray-400 text-xs">
                    {r.target || '—'}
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
