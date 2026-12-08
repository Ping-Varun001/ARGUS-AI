import React from 'react';
import { AlertCircle, RefreshCw, Inbox } from 'lucide-react';

export const LoadingSkeleton: React.FC<{ rows?: number }> = ({ rows = 5 }) => {
  return (
    <div
      role="status"
      aria-label="Loading audit records"
      className="space-y-3 p-4 bg-[#171717] border border-white/10 rounded-xl animate-pulse"
    >
      <div className="h-4 bg-[#2a2a2a] rounded w-1/4 mb-4"></div>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex space-x-4 py-2 border-b border-white/5 last:border-b-0">
          <div className="h-3 bg-[#2a2a2a] rounded w-1/6"></div>
          <div className="h-3 bg-[#2a2a2a] rounded w-2/6"></div>
          <div className="h-3 bg-[#2a2a2a] rounded w-1/6"></div>
          <div className="h-3 bg-[#2a2a2a] rounded w-1/6"></div>
          <div className="h-3 bg-[#2a2a2a] rounded w-1/6"></div>
        </div>
      ))}
      <span className="sr-only">Loading...</span>
    </div>
  );
};

export const EmptyState: React.FC<{
  title?: string;
  message?: string;
  onRefresh?: () => void;
}> = ({
  title = 'No Audit Events Found',
  message = 'No events match the current filter criteria or the database has not yet received proxy traffic.',
  onRefresh,
}) => {
  return (
    <div
      role="region"
      aria-label="Empty state"
      className="text-center py-12 px-4 border border-dashed border-white/10 rounded-xl bg-[#171717]"
    >
      <Inbox className="w-10 h-10 text-[#666666] mx-auto mb-3" />
      <h3 className="text-base font-semibold text-[#ececec] mb-1">{title}</h3>
      <p className="text-xs text-[#9b9b9b] max-w-md mx-auto mb-4">{message}</p>
      {onRefresh && (
        <button
          onClick={onRefresh}
          className="inline-flex items-center px-3 py-1.5 rounded-lg text-xs font-medium bg-[#212121] hover:bg-[#2a2a2a] text-[#ececec] border border-white/10 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
          Refresh
        </button>
      )}
    </div>
  );
};

export const ErrorAlert: React.FC<{
  title?: string;
  message: string;
  onRetry?: () => void;
}> = ({ title = 'Failed to Load Audit Data', message, onRetry }) => {
  return (
    <div
      role="alert"
      aria-label="Error Alert"
      className="p-4 bg-rose-950/40 border border-rose-800/60 rounded-lg text-rose-200 flex items-start justify-between gap-3"
    >
      <div className="flex items-start space-x-3">
        <AlertCircle className="w-5 h-5 text-rose-400 mt-0.5 flex-shrink-0" />
        <div>
          <h4 className="text-sm font-semibold text-rose-200">{title}</h4>
          <p className="text-xs text-rose-300/90 mt-0.5 font-mono break-all">{message}</p>
        </div>
      </div>
      {onRetry && (
        <button
          onClick={onRetry}
          className="px-3 py-1 bg-rose-900/60 hover:bg-rose-800/80 text-rose-100 text-xs font-medium rounded border border-rose-700/60 transition-colors flex items-center flex-shrink-0"
        >
          <RefreshCw className="w-3 h-3 mr-1" />
          Retry
        </button>
      )}
    </div>
  );
};
