import React from 'react';
import type { AgentRun } from '../types';
import { CheckCircle2, Clock, XCircle, MinusCircle, AlertCircle } from 'lucide-react';

interface AgentStatusMatrixProps {
  agentRuns: AgentRun[];
}

const FIXED_PIPELINE_AGENTS = [
  { name: 'content_inspection_agent', label: 'Content Inspection', stage: 1, optional: false },
  { name: 'destination_trust_agent', label: 'Destination Trust', stage: 1, optional: false },
  { name: 'behavior_risk_agent', label: 'Behavior / Insider-Risk', stage: 1, optional: true },
  { name: 'policy_evaluation_agent', label: 'Policy Evaluation', stage: 2, optional: false },
  { name: 'risk_assessment_agent', label: 'Risk Assessment', stage: 3, optional: false },
  { name: 'llm_assisted_agent', label: 'LLM-Assisted Semantic', stage: 3, optional: true },
  { name: 'explanation_agent', label: 'Explanation Synthesis', stage: 5, optional: false },
];

export const AgentStatusMatrix: React.FC<AgentStatusMatrixProps> = ({ agentRuns }) => {
  const runsByName = new Map<string, AgentRun>();
  for (const run of agentRuns) {
    runsByName.set(run.agent_name, run);
  }

  return (
    <div className="bg-gray-900/60 border border-gray-800 rounded-lg overflow-hidden shadow-sm">
      <div className="px-4 py-3 bg-gray-900 border-b border-gray-800 flex items-center justify-between">
        <div className="flex items-center space-x-2">
          <span className="font-semibold text-sm text-gray-200">5-Stage Multi-Agent Pipeline</span>
          <span className="text-xs text-gray-400 bg-gray-800 px-2 py-0.5 rounded font-mono">
            7 Fixed Agents
          </span>
        </div>
        <span className="text-xs text-gray-400">
          Executed in strict staged dependency order
        </span>
      </div>

      <div className="divide-y divide-gray-800/60">
        {FIXED_PIPELINE_AGENTS.map((def) => {
          const run = runsByName.get(def.name);
          const status = run ? run.status : 'skipped';

          let statusBadge = (
            <span
              aria-label={`${def.name}: Skipped / Not Run`}
              className="inline-flex items-center text-xs font-medium text-gray-400 bg-gray-800/80 px-2 py-0.5 rounded border border-gray-700"
            >
              <MinusCircle className="w-3 h-3 mr-1 text-gray-400" />
              Skipped
            </span>
          );

          if (status === 'completed') {
            statusBadge = (
              <span
                aria-label={`${def.name}: Completed`}
                className="inline-flex items-center text-xs font-semibold text-emerald-300 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/50"
              >
                <CheckCircle2 className="w-3 h-3 mr-1 text-emerald-400" />
                Completed
              </span>
            );
          } else if (status === 'timed_out') {
            statusBadge = (
              <span
                aria-label={`${def.name}: Timed Out`}
                className="inline-flex items-center text-xs font-semibold text-amber-300 bg-amber-950/80 px-2 py-0.5 rounded border border-amber-600/70"
              >
                <Clock className="w-3 h-3 mr-1 text-amber-400" />
                Timed Out
              </span>
            );
          } else if (status === 'failed') {
            statusBadge = (
              <span
                aria-label={`${def.name}: Failed`}
                className="inline-flex items-center text-xs font-semibold text-rose-300 bg-rose-950/80 px-2 py-0.5 rounded border border-rose-600/70"
              >
                <XCircle className="w-3 h-3 mr-1 text-rose-400" />
                Failed
              </span>
            );
          }

          return (
            <div
              key={def.name}
              data-testid={`agent-row-${def.name}`}
              className="p-3.5 hover:bg-gray-850/50 transition-colors flex flex-col md:flex-row md:items-center justify-between gap-2"
            >
              <div className="flex-1">
                <div className="flex items-center space-x-2">
                  <span className="text-xs font-mono font-bold text-indigo-400 bg-indigo-950/60 border border-indigo-900/40 px-1.5 py-0.5 rounded">
                    Stage {def.stage}
                  </span>
                  <span className="text-sm font-semibold text-gray-200">{def.label}</span>
                  {def.optional && (
                    <span className="text-[10px] text-gray-400 border border-gray-700/60 px-1.5 py-0.2 rounded font-mono">
                      optional
                    </span>
                  )}
                  <span className="text-xs text-gray-500 font-mono hidden lg:inline">
                    ({def.name})
                  </span>
                </div>

                {run && run.reason_codes && run.reason_codes.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {run.reason_codes.map((rc, idx) => (
                      <span
                        key={idx}
                        className="text-[11px] font-mono bg-gray-800 text-gray-300 px-1.5 py-0.5 rounded border border-gray-700/60"
                      >
                        {rc}
                      </span>
                    ))}
                  </div>
                )}

                {run && run.limitations && run.limitations.length > 0 && (
                  <div className="mt-1 flex items-start gap-1 text-[11px] text-gray-400 italic">
                    <AlertCircle className="w-3 h-3 text-gray-500 mt-0.5 flex-shrink-0" />
                    <span>{run.limitations.join(' | ')}</span>
                  </div>
                )}
              </div>

              <div className="flex items-center space-x-4 self-end md:self-center">
                <div className="text-right">
                  <div className="text-xs font-mono text-gray-400">
                    {run && run.latency_ms !== null ? `${run.latency_ms.toFixed(1)}ms` : '—'}
                  </div>
                  <div className="text-[10px] text-gray-500 font-mono">
                    v{run ? run.schema_version : '1.0.0'}
                  </div>
                </div>
                <div>{statusBadge}</div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
