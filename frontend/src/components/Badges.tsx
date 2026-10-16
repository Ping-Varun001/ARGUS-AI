import React from 'react';
import type { EnforcementStatus, InspectionStatus, PolicyDecision, RiskLevel } from '../types';
import {
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  ArrowUpRight,
  Send,
  Ban,
  Radio,
  FileQuestion,
  AlertOctagon,
} from 'lucide-react';

export const DecisionBadge: React.FC<{ decision: PolicyDecision | null | undefined }> = ({
  decision,
}) => {
  if (!decision) {
    return (
      <span
        aria-label="Decision Pending"
        className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-gray-800 text-gray-400 border border-gray-700"
      >
        PENDING
      </span>
    );
  }

  const configs: Record<
    PolicyDecision,
    { bg: string; text: string; border: string; icon: React.ReactNode; label: string }
  > = {
    ALLOW: {
      bg: 'bg-emerald-950/70',
      text: 'text-emerald-300',
      border: 'border-emerald-600/80',
      icon: <ShieldCheck className="w-3.5 h-3.5 mr-1 text-emerald-400" />,
      label: 'ALLOW',
    },
    WARN: {
      bg: 'bg-amber-950/70',
      text: 'text-amber-300',
      border: 'border-amber-600/80',
      icon: <AlertTriangle className="w-3.5 h-3.5 mr-1 text-amber-400" />,
      label: 'WARN',
    },
    BLOCK: {
      bg: 'bg-rose-950/70',
      text: 'text-rose-300',
      border: 'border-rose-600/80',
      icon: <ShieldAlert className="w-3.5 h-3.5 mr-1 text-rose-400" />,
      label: 'BLOCK',
    },
    ESCALATE: {
      bg: 'bg-purple-950/70',
      text: 'text-purple-300',
      border: 'border-purple-600/80',
      icon: <ArrowUpRight className="w-3.5 h-3.5 mr-1 text-purple-400" />,
      label: 'ESCALATE',
    },
  };

  const c = configs[decision] || {
    bg: 'bg-gray-800',
    text: 'text-gray-300',
    border: 'border-gray-700',
    icon: null,
    label: decision,
  };

  return (
    <span
      aria-label={`Policy Decision: ${c.label}`}
      className={`inline-flex items-center px-2.5 py-1 rounded-md text-xs font-bold uppercase tracking-wider ${c.bg} ${c.text} border ${c.border} shadow-sm`}
    >
      {c.icon}
      {c.label}
    </span>
  );
};

export const EnforcementBadge: React.FC<{ status: EnforcementStatus | null | undefined }> = ({
  status,
}) => {
  if (!status) {
    return (
      <span
        aria-label="Enforcement Pending"
        className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-gray-800/80 text-gray-400 border border-dashed border-gray-700"
      >
        Not Recorded
      </span>
    );
  }

  const configs: Record<
    EnforcementStatus,
    { bg: string; text: string; border: string; icon: React.ReactNode; label: string }
  > = {
    forwarded: {
      bg: 'bg-blue-950/60',
      text: 'text-blue-300',
      border: 'border-blue-500/50',
      icon: <Send className="w-3.5 h-3.5 mr-1 text-blue-400" />,
      label: 'Forwarded',
    },
    forwarded_with_warning: {
      bg: 'bg-amber-950/60',
      text: 'text-amber-300',
      border: 'border-amber-500/50',
      icon: <AlertTriangle className="w-3.5 h-3.5 mr-1 text-amber-400" />,
      label: 'Forwarded w/ Warning',
    },
    blocked: {
      bg: 'bg-red-950/60',
      text: 'text-red-300',
      border: 'border-red-500/50',
      icon: <Ban className="w-3.5 h-3.5 mr-1 text-red-400" />,
      label: 'Blocked (Dropped)',
    },
    warning_returned: {
      bg: 'bg-yellow-950/60',
      text: 'text-yellow-300',
      border: 'border-yellow-500/50',
      icon: <AlertTriangle className="w-3.5 h-3.5 mr-1 text-yellow-400" />,
      label: 'Warning Returned',
    },
    escalated: {
      bg: 'bg-indigo-950/60',
      text: 'text-indigo-300',
      border: 'border-indigo-500/50',
      icon: <Radio className="w-3.5 h-3.5 mr-1 text-indigo-400" />,
      label: 'Escalated (Held)',
    },
    enforcement_failed: {
      bg: 'bg-rose-950/90',
      text: 'text-rose-200',
      border: 'border-rose-400 ring-1 ring-rose-500',
      icon: <AlertOctagon className="w-3.5 h-3.5 mr-1 text-rose-300" />,
      label: 'Enforcement Failed',
    },
    not_applicable: {
      bg: 'bg-slate-900',
      text: 'text-slate-400',
      border: 'border-slate-800',
      icon: null,
      label: 'N/A',
    },
  };

  const c = configs[status] || {
    bg: 'bg-gray-800',
    text: 'text-gray-400',
    border: 'border-gray-700',
    icon: null,
    label: status,
  };

  return (
    <span
      aria-label={`Observed Enforcement: ${c.label}`}
      className={`inline-flex items-center px-2.5 py-1 rounded-md text-xs font-semibold ${c.bg} ${c.text} border ${c.border}`}
    >
      {c.icon}
      <span>{c.label}</span>
    </span>
  );
};

export const InspectionBadge: React.FC<{ status: InspectionStatus | null | undefined }> = ({
  status,
}) => {
  if (!status) return null;

  const configs: Record<
    InspectionStatus,
    { bg: string; text: string; border: string; label: string }
  > = {
    inspected: {
      bg: 'bg-cyan-950/60',
      text: 'text-cyan-300',
      border: 'border-cyan-600/40',
      label: 'Inspected',
    },
    metadata_only: {
      bg: 'bg-amber-950/50',
      text: 'text-amber-300',
      border: 'border-amber-600/40',
      label: 'Metadata Only (CONNECT)',
    },
    unsupported_content_type: {
      bg: 'bg-orange-950/50',
      text: 'text-orange-300',
      border: 'border-orange-600/40',
      label: 'Unsupported Content-Type',
    },
    unsupported_protocol: {
      bg: 'bg-yellow-950/50',
      text: 'text-yellow-300',
      border: 'border-yellow-600/40',
      label: 'Unsupported Protocol',
    },
    body_too_large: {
      bg: 'bg-red-950/50',
      text: 'text-red-300',
      border: 'border-red-600/40',
      label: 'Body Too Large',
    },
    extraction_failed: {
      bg: 'bg-red-950/60',
      text: 'text-red-300',
      border: 'border-red-600/50',
      label: 'Extraction Failed',
    },
    not_attempted: {
      bg: 'bg-gray-900',
      text: 'text-gray-400',
      border: 'border-gray-800',
      label: 'Not Attempted',
    },
    analysis_unavailable: {
      bg: 'bg-purple-950/60',
      text: 'text-purple-300',
      border: 'border-purple-600/40',
      label: 'Analysis Unavailable',
    },
  };

  const c = configs[status] || {
    bg: 'bg-gray-800',
    text: 'text-gray-300',
    border: 'border-gray-700',
    label: status,
  };

  return (
    <span
      aria-label={`Inspection Status: ${c.label}`}
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium ${c.bg} ${c.text} border ${c.border}`}
    >
      <FileQuestion className="w-3 h-3 mr-1 opacity-70" />
      {c.label}
    </span>
  );
};

export const RiskScoreBadge: React.FC<{
  score: number | null | undefined;
  level?: RiskLevel | null | undefined;
}> = ({ score, level }) => {
  if (score === null || score === undefined) {
    return (
      <span
        aria-label="Risk Score: None"
        className="inline-flex items-center text-xs text-gray-500 font-mono"
      >
        —
      </span>
    );
  }

  const lvl = level || (score < 40 ? 'low' : score < 70 ? 'medium' : score < 90 ? 'high' : 'critical');

  const configs: Record<RiskLevel, { text: string; bg: string; border: string }> = {
    low: { text: 'text-emerald-400', bg: 'bg-emerald-950/40', border: 'border-emerald-800/40' },
    medium: { text: 'text-amber-400', bg: 'bg-amber-950/40', border: 'border-amber-800/40' },
    high: { text: 'text-orange-400', bg: 'bg-orange-950/40', border: 'border-orange-800/40' },
    critical: { text: 'text-rose-400', bg: 'bg-rose-950/50', border: 'border-rose-800/50' },
  };

  const c = configs[lvl] || configs.low;

  return (
    <div
      aria-label={`Risk Score: ${score.toFixed(1)}, Level: ${lvl}`}
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-mono font-bold ${c.bg} ${c.text} border ${c.border}`}
    >
      <span>{score.toFixed(1)}</span>
      <span className="text-[10px] font-sans font-medium uppercase tracking-wider opacity-80">
        ({lvl})
      </span>
    </div>
  );
};
