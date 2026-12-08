import React from 'react';
import type { AgentRun } from '../types';
import { CheckCircle2, Clock, XCircle, MinusCircle, GitBranch } from 'lucide-react';

interface AgentStatusMatrixProps {
  agentRuns: AgentRun[];
}

const FIXED_PIPELINE_AGENTS = [
  {
    name: 'content_inspection_agent',
    label: 'Content Inspection',
    stage: 1,
    desc: 'Scans payload text for secrets, PII, and policy triggers.',
    optional: false,
  },
  {
    name: 'destination_trust_agent',
    label: 'Destination Trust',
    stage: 1,
    desc: 'Classifies target domain against trust & lookalike lists.',
    optional: false,
  },
  {
    name: 'behavior_risk_agent',
    label: 'Behavior / Insider-Risk',
    stage: 1,
    desc: 'Evaluates session request burst & anomaly history.',
    optional: true,
  },
  {
    name: 'policy_evaluation_agent',
    label: 'Policy Evaluation',
    stage: 2,
    desc: 'Matches findings against mandatory & advisory rules.',
    optional: false,
  },
  {
    name: 'risk_assessment_agent',
    label: 'Risk Assessment',
    stage: 3,
    desc: 'Computes composite 0–100 score and risk tier.',
    optional: false,
  },
  {
    name: 'llm_assisted_agent',
    label: 'LLM-Assisted Semantic',
    stage: 3,
    desc: 'Optional supplemental semantic classification signal.',
    optional: true,
  },
  {
    name: 'explanation_agent',
    label: 'Explanation Synthesis',
    stage: 5,
    desc: 'Builds rule-grounded audit summary for reviewers.',
    optional: false,
  },
];

export const AgentStatusMatrix: React.FC<AgentStatusMatrixProps> = ({ agentRuns }) => {
  const runsByName = new Map<string, AgentRun>();
  for (const run of agentRuns) {
    runsByName.set(run.agent_name, run);
  }

  const completedCount = FIXED_PIPELINE_AGENTS.filter(
    (def) => runsByName.get(def.name)?.status === 'completed'
  ).length;
  const totalLatency = agentRuns.reduce((acc, r) => acc + (r.latency_ms ?? 0), 0);

  return (
    <div className="bg-[#171717] border border-white/10 rounded-2xl p-5 space-y-4">
      {/* Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center space-x-2">
          <GitBranch className="w-4 h-4 text-[#9b9b9b]" />
          <h3 className="text-sm font-semibold text-[#ececec]">5-Stage Multi-Agent Pipeline</h3>
        </div>
        <div className="text-xs text-[#9b9b9b] font-mono">
          {completedCount} / {FIXED_PIPELINE_AGENTS.length} Completed
          {totalLatency > 0 ? ` · ${totalLatency.toFixed(1)} ms` : ''}
        </div>
      </div>

      {/* 2-Column Step Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {FIXED_PIPELINE_AGENTS.map((def, idx) => {
          const run = runsByName.get(def.name);
          const status = run ? run.status : 'skipped';

          let icon = <MinusCircle className="w-4 h-4 text-[#7a7a7a] shrink-0 mt-0.5" />;
          let pill = (
            <span
              aria-label={`${def.name}: Skipped / Not Run`}
              className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#9b9b9b] bg-[#1e1e1e] px-2.5 py-0.5 rounded-full border border-white/10 shrink-0"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-[#7a7a7a]" />
              Skipped
            </span>
          );

          if (status === 'completed') {
            icon = <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />;
            pill = (
              <span
                aria-label={`${def.name}: Completed`}
                className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-300 bg-emerald-500/10 px-2.5 py-0.5 rounded-full border border-emerald-500/25 shrink-0"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                Completed
              </span>
            );
          } else if (status === 'timed_out') {
            icon = <Clock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />;
            pill = (
              <span
                aria-label={`${def.name}: Timed Out`}
                className="inline-flex items-center gap-1.5 text-[11px] font-medium text-amber-300 bg-amber-500/10 px-2.5 py-0.5 rounded-full border border-amber-500/25 shrink-0"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                Timed Out
              </span>
            );
          } else if (status === 'failed') {
            icon = <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />;
            pill = (
              <span
                aria-label={`${def.name}: Failed`}
                className="inline-flex items-center gap-1.5 text-[11px] font-medium text-rose-300 bg-rose-500/10 px-2.5 py-0.5 rounded-full border border-rose-500/25 shrink-0"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                Failed
              </span>
            );
          }

          const subtitle =
            run && run.limitations && run.limitations.length > 0
              ? run.limitations.join(' · ')
              : def.desc;

          return (
            <div
              key={def.name}
              data-testid={`agent-row-${def.name}`}
              className="p-3.5 bg-[#111111] border border-white/10 rounded-xl flex flex-col justify-between gap-2.5 hover:border-white/20 transition-colors"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start space-x-2.5 min-w-0">
                  {icon}
                  <div className="min-w-0">
                    <div className="flex items-center flex-wrap gap-1.5">
                      <span className="text-xs font-mono text-[#7a7a7a]">{idx + 1}.</span>
                      <span className="text-xs font-semibold text-[#ececec]">
                        {def.label}
                      </span>
                      <span className="text-[10px] text-[#7a7a7a] bg-[#1c1c1c] px-1.5 py-0.5 rounded border border-white/5">
                        Stage {def.stage}
                      </span>
                      {def.optional && (
                        <span className="text-[10px] text-[#7a7a7a]">optional</span>
                      )}
                    </div>
                    <p className="text-[11px] text-[#9b9b9b] mt-1 leading-snug line-clamp-2">
                      {subtitle}
                    </p>
                  </div>
                </div>

                {pill}
              </div>

              {(run?.reason_codes?.length || run?.latency_ms !== undefined) && (
                <div className="flex items-center justify-between gap-2 pt-2 border-t border-white/5">
                  <div className="flex flex-wrap gap-1 min-w-0">
                    {(run?.reason_codes || []).map((rc, rIdx) => (
                      <span
                        key={rIdx}
                        className="text-[10px] font-mono bg-[#1a1a1a] text-[#b4b4b4] px-1.5 py-0.5 rounded border border-white/10"
                      >
                        {rc}
                      </span>
                    ))}
                  </div>
                  <span className="text-[11px] font-mono text-[#7a7a7a] shrink-0">
                    {run && run.latency_ms !== null ? `${run.latency_ms.toFixed(1)}ms` : '—'}
                  </span>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
