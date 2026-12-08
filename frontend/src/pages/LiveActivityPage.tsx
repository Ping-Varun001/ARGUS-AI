import React, { useState, useEffect, useCallback } from 'react';
import {
  ArrowUp,
  Paperclip,
  RefreshCw,
  CheckCircle2,
  ShieldAlert,
  AlertTriangle,
  SlidersHorizontal,
  XCircle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import type { GatewayHealth, GatewaySubmitResult } from '../types';
import {
  fetchGatewayHealth,
  submitGatewayActivity,
  submitGatewayFile,
} from '../api/client';
import { SafeText } from '../components/SafeText';

interface LiveActivityPageProps {
  onInspectEvent: (eventId: string) => void;
}

type InputMode = 'text' | 'file';

const PRESET_HOSTS = [
  { value: '127.0.0.1', label: 'Internal Simulator (Approved)' },
  { value: 'approved.corp.local', label: 'Approved Corporate Site' },
  { value: 'restricted.corp.local', label: 'Restricted Site' },
  { value: 'prohibited.test', label: 'Prohibited Site' },
  { value: 'external-ai.example.com', label: 'External AI Site (Unknown)' },
];

export const LiveActivityPage: React.FC<LiveActivityPageProps> = ({ onInspectEvent }) => {
  const [health, setHealth] = useState<GatewayHealth | null>(null);
  const [healthLoading, setHealthLoading] = useState<boolean>(true);
  const [showOptions, setShowOptions] = useState<boolean>(false);
  const [showDetails, setShowDetails] = useState<boolean>(false);

  const [mode, setMode] = useState<InputMode>('text');
  const [destinationHost, setDestinationHost] = useState<string>('127.0.0.1');
  const [customHost, setCustomHost] = useState<string>('');
  const [sessionId, setSessionId] = useState<string>('sess-emp-web-01');
  const [requestId, setRequestId] = useState<string>('');
  const [contentType, setContentType] = useState<string>('application/json');
  const [payload, setPayload] = useState<string>(
    'Submitting quarterly project status update for team review.'
  );

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [latestResult, setLatestResult] = useState<GatewaySubmitResult | null>(null);
  const [history, setHistory] = useState<GatewaySubmitResult[]>([]);

  const loadHealth = useCallback(async () => {
    setHealthLoading(true);
    try {
      const data = await fetchGatewayHealth();
      setHealth(data);
    } catch {
      setHealth(null);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealth();
  }, [loadHealth]);

  const applyPreset = (
    preset: 'safe' | 'secret' | 'pci' | 'ssn' | 'email' | 'prohibited'
  ) => {
    setMode('text');
    setContentType('application/json');
    const rand = Math.floor(Math.random() * 900) + 100;
    setSubmitError(null);

    if (preset === 'safe') {
      setDestinationHost('127.0.0.1');
      setRequestId(`web-safe-${rand}`);
      setPayload('Updated system architecture notes for team review.');
    } else if (preset === 'secret') {
      setDestinationHost('127.0.0.1');
      setRequestId(`web-secret-${rand}`);
      setPayload(
        'Deploying config with api_key: ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef'
      );
    } else if (preset === 'pci') {
      setDestinationHost('external-ai.example.com');
      setRequestId(`web-pci-${rand}`);
      setPayload('Corporate travel card number: 4111-1111-1111-9876');
    } else if (preset === 'ssn') {
      setDestinationHost('external-ai.example.com');
      setRequestId(`web-ssn-${rand}`);
      setPayload('Employee tax record SSN: 000-00-5432');
    } else if (preset === 'email') {
      setDestinationHost('127.0.0.1');
      setRequestId(`web-warn-${rand}`);
      setPayload('Please send the invoice to billing-admin@corp.internal');
    } else if (preset === 'prohibited') {
      setDestinationHost('prohibited.test');
      setRequestId(`web-prohib-${rand}`);
      setPayload('Uploading internal summary to external site.');
    }
  };

  const readFileAsBase64 = (file: File): Promise<string> =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = typeof reader.result === 'string' ? reader.result : '';
        const idx = res.indexOf(',');
        resolve(idx >= 0 ? res.slice(idx + 1) : res);
      };
      reader.onerror = () => reject(new Error('Failed to read selected file'));
      reader.readAsDataURL(file);
    });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmitError(null);

    const effectiveHost = (customHost.trim() || destinationHost).trim();
    const effectiveReqId = requestId.trim() || undefined;
    const effectiveSession = sessionId.trim() || undefined;

    try {
      let result: GatewaySubmitResult;
      if (mode === 'file') {
        if (!selectedFile) {
          throw new Error('Please select a PDF, DOCX, or TXT file first.');
        }
        const b64 = await readFileAsBase64(selectedFile);
        result = await submitGatewayFile({
          request_id: effectiveReqId,
          session_id: effectiveSession,
          destination_host: effectiveHost,
          filename: selectedFile.name,
          file_mime_type: selectedFile.type || 'application/octet-stream',
          content_base64: b64,
        });
      } else {
        result = await submitGatewayActivity({
          request_id: effectiveReqId,
          session_id: effectiveSession,
          destination_host: effectiveHost,
          path: '/destination/synthetic',
          method: 'POST',
          content_type: contentType,
          payload,
        });
      }

      setLatestResult(result);
      setHistory((prev) => [result, ...prev].slice(0, 10));
      loadHealth();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to send request';
      setSubmitError(msg);
      loadHealth();
    } finally {
      setSubmitting(false);
    }
  };

  const isGatewayUp = health?.gateway_available === true;

  return (
    <div className="max-w-3xl mx-auto space-y-6 py-2" data-testid="live-activity-view">
      {/* Clean Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-[#ececec] tracking-tight">
            What would you like to send?
          </h1>
          <div className="flex items-center space-x-2 mt-1 text-xs text-[#9b9b9b]">
            {health ? (
              <span className="inline-flex items-center">
                <span
                  className={`w-1.5 h-1.5 rounded-full mr-1.5 ${
                    isGatewayUp ? 'bg-emerald-400' : 'bg-rose-500'
                  }`}
                />
                {isGatewayUp
                  ? `Gateway Online (${health.gateway_host}:${health.gateway_port})`
                  : `Gateway Unavailable (${health.gateway_host}:${health.gateway_port})`}
              </span>
            ) : (
              <span>Checking gateway...</span>
            )}
          </div>
        </div>

        <button
          type="button"
          onClick={loadHealth}
          disabled={healthLoading}
          className="inline-flex items-center px-2.5 py-1.5 text-xs text-[#9b9b9b] hover:text-[#ececec] bg-[#171717] hover:bg-[#212121] rounded-lg border border-white/10 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${healthLoading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Offline Banner */}
      {health && !health.gateway_available && (
        <div className="p-3.5 bg-rose-500/10 border border-rose-500/25 rounded-xl text-xs text-rose-200 flex items-start space-x-2.5">
          <XCircle className="w-4 h-4 text-rose-400 mt-0.5 shrink-0" />
          <div>
            <div className="font-medium text-rose-200">
              mitmproxy Security Gateway is currently unreachable on {health.gateway_host}:
              {health.gateway_port}
            </div>
            <p className="text-rose-200/80 mt-0.5">
              Start the services with <code className="px-1 py-0.5 bg-black/40 rounded">.\scripts\start_all_services.ps1</code> and click Refresh.
            </p>
          </div>
        </div>
      )}

      {/* Quick Example Chips */}
      <div className="flex flex-wrap gap-1.5">
        <button
          type="button"
          onClick={() => applyPreset('safe')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          Safe message
        </button>
        <button
          type="button"
          onClick={() => applyPreset('email')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          Email warning
        </button>
        <button
          type="button"
          onClick={() => applyPreset('secret')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          API key leak
        </button>
        <button
          type="button"
          onClick={() => applyPreset('pci')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          Credit card
        </button>
        <button
          type="button"
          onClick={() => applyPreset('ssn')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          SSN / PII
        </button>
        <button
          type="button"
          onClick={() => applyPreset('prohibited')}
          className="px-3 py-1.5 text-xs rounded-full bg-[#171717] hover:bg-[#212121] text-[#ececec] border border-white/10 transition-colors"
        >
          Prohibited site
        </button>
      </div>

      {/* ChatGPT-style Composer */}
      <form
        onSubmit={handleSubmit}
        className="bg-[#212121] border border-white/10 rounded-2xl p-3.5 shadow-lg space-y-3"
      >
        {mode === 'text' ? (
          <div>
            <label htmlFor="gateway-payload" className="sr-only">
              User Input / Outbound Payload
            </label>
            <textarea
              id="gateway-payload"
              rows={4}
              value={payload}
              onChange={(e) => setPayload(e.target.value)}
              placeholder="Message or data to send..."
              className="w-full bg-transparent text-sm text-[#ececec] placeholder-[#7a7a7a] focus:outline-none resize-none leading-relaxed px-1"
            />
          </div>
        ) : (
          <div className="p-4 bg-[#171717] border border-dashed border-white/15 rounded-xl text-center space-y-2">
            <label
              htmlFor="gateway-file-input"
              className="block text-xs font-medium text-[#ececec] cursor-pointer"
            >
              Choose a PDF, DOCX, or TXT file
            </label>
            <input
              id="gateway-file-input"
              type="file"
              accept=".pdf,.docx,.txt,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,text/plain"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="text-xs text-[#9b9b9b] file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-medium file:bg-[#2a2a2a] file:text-[#ececec] hover:file:bg-[#333333]"
            />
            {selectedFile && (
              <p className="text-xs text-emerald-400">
                Selected: {selectedFile.name} ({selectedFile.size} bytes)
              </p>
            )}
          </div>
        )}

        {/* Collapsible Options */}
        {showOptions && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-white/10">
            <div>
              <label
                htmlFor="gateway-destination"
                className="block text-[11px] text-[#9b9b9b] mb-1"
              >
                Destination
              </label>
              <select
                id="gateway-destination"
                value={destinationHost}
                onChange={(e) => setDestinationHost(e.target.value)}
                className="w-full bg-[#171717] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              >
                {PRESET_HOSTS.map((h) => (
                  <option key={h.value} value={h.value}>
                    {h.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="gateway-custom-host"
                className="block text-[11px] text-[#9b9b9b] mb-1"
              >
                Custom Host (Optional)
              </label>
              <input
                id="gateway-custom-host"
                type="text"
                placeholder="e.g. external-site.com"
                value={customHost}
                onChange={(e) => setCustomHost(e.target.value)}
                className="w-full bg-[#171717] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              />
            </div>

            <div>
              <label
                htmlFor="gateway-session-id"
                className="block text-[11px] text-[#9b9b9b] mb-1"
              >
                Session ID
              </label>
              <input
                id="gateway-session-id"
                type="text"
                value={sessionId}
                onChange={(e) => setSessionId(e.target.value)}
                className="w-full bg-[#171717] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              />
            </div>

            <div>
              <label
                htmlFor="gateway-request-id"
                className="block text-[11px] text-[#9b9b9b] mb-1"
              >
                Request ID (Optional)
              </label>
              <input
                id="gateway-request-id"
                type="text"
                placeholder="Auto-generated"
                value={requestId}
                onChange={(e) => setRequestId(e.target.value)}
                className="w-full bg-[#171717] border border-white/10 rounded-lg px-2.5 py-1.5 text-xs text-[#ececec] focus:outline-none focus:border-white/25"
              />
            </div>
          </div>
        )}

        {/* Composer Bottom Bar */}
        <div className="flex items-center justify-between pt-1">
          <div className="flex items-center space-x-1.5">
            <button
              type="button"
              onClick={() => setMode(mode === 'text' ? 'file' : 'text')}
              className={`inline-flex items-center px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                mode === 'file'
                  ? 'bg-[#2f2f2f] text-white'
                  : 'text-[#9b9b9b] hover:text-[#ececec] hover:bg-[#2a2a2a]'
              }`}
            >
              <Paperclip className="w-3.5 h-3.5 mr-1.5" />
              {mode === 'file' ? 'Text Input' : 'Attach File'}
            </button>

            <button
              type="button"
              onClick={() => setShowOptions((v) => !v)}
              className={`inline-flex items-center px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                showOptions
                  ? 'bg-[#2f2f2f] text-white'
                  : 'text-[#9b9b9b] hover:text-[#ececec] hover:bg-[#2a2a2a]'
              }`}
            >
              <SlidersHorizontal className="w-3.5 h-3.5 mr-1.5" />
              Destination: {customHost.trim() || destinationHost}
            </button>
          </div>

          <button
            type="submit"
            disabled={submitting}
            aria-label="Send Activity Through ARGUS Gateway"
            className="inline-flex items-center px-3.5 py-1.5 rounded-full text-xs font-semibold bg-[#ececec] hover:bg-white disabled:opacity-40 text-[#0d0d0d] transition-colors"
          >
            <ArrowUp className="w-3.5 h-3.5 mr-1" />
            {submitting ? 'Checking...' : 'Send'}
          </button>
        </div>
      </form>

      {submitError && (
        <div className="p-3.5 bg-rose-500/10 border border-rose-500/25 rounded-xl text-xs text-rose-200">
          {submitError}
        </div>
      )}

      {/* Clean Verdict Output */}
      {latestResult && (
        <div className="bg-[#171717] border border-white/10 rounded-2xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start space-x-3">
              {latestResult.policy_decision === 'ALLOW' ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-400 mt-0.5 shrink-0" />
              ) : latestResult.policy_decision === 'WARN' ? (
                <AlertTriangle className="w-5 h-5 text-amber-400 mt-0.5 shrink-0" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-rose-400 mt-0.5 shrink-0" />
              )}
              <div>
                <div className="text-sm font-semibold text-[#ececec]">
                  {latestResult.policy_decision ?? 'PROCESSED'} — HTTP{' '}
                  {latestResult.proxy_http_status}
                </div>
                <p className="text-xs text-[#9b9b9b] mt-1 leading-relaxed">
                  {latestResult.explanation ? (
                    <SafeText content={latestResult.explanation} className="font-sans text-xs text-[#b4b4b4]" />
                  ) : latestResult.proxy_http_status === 200 ? (
                    'Your request passed security checks and was delivered.'
                  ) : (
                    'This request was blocked by security policy.'
                  )}
                </p>
              </div>
            </div>

            <span className="text-xs px-2.5 py-1 rounded-full bg-[#212121] border border-white/10 text-[#ececec] shrink-0">
              {latestResult.destination_host}
            </span>
          </div>

          {/* Concise Outcome Line */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-white/10 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-[#9b9b9b]">
              <span>
                Delivery:{' '}
                <strong className="text-[#ececec]">
                  {latestResult.destination_receipt_status === 'received'
                    ? 'Delivered'
                    : latestResult.destination_receipt_status === 'confirmed_absent'
                    ? 'CONFIRMED ABSENT (404)'
                    : latestResult.destination_receipt_status}
                </strong>
              </span>
              {latestResult.matched_rule_ids.map((rule) => (
                <span
                  key={rule}
                  className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#212121] border border-white/10 text-[#ececec]"
                >
                  {rule}
                </span>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setShowDetails((v) => !v)}
              className="inline-flex items-center text-xs text-[#9b9b9b] hover:text-[#ececec]"
            >
              {showDetails ? 'Hide details' : 'Technical details'}
              {showDetails ? (
                <ChevronUp className="w-3.5 h-3.5 ml-1" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5 ml-1" />
              )}
            </button>
          </div>

          {showDetails && (
            <div className="p-3 bg-[#0d0d0d] border border-white/10 rounded-xl text-xs font-mono text-[#9b9b9b] space-y-1.5">
              <div>Correlation ID: {latestResult.correlation_id}</div>
              <div>Inspection: {latestResult.inspection_status ?? 'inspected'}</div>
              <div>Enforcement: {latestResult.enforcement_status ?? 'recorded'}</div>
              {latestResult.risk_score !== null && (
                <div>
                  Risk Score: {latestResult.risk_score} ({latestResult.risk_level})
                </div>
              )}
              {latestResult.destination_receipt_sha256 && (
                <div className="break-all">
                  Receipt SHA-256: {latestResult.destination_receipt_sha256}
                </div>
              )}
              {latestResult.event_id && (
                <button
                  type="button"
                  onClick={() => onInspectEvent(latestResult.event_id!)}
                  className="mt-2 inline-flex items-center text-xs font-sans font-medium text-[#ececec] hover:underline"
                >
                  Inspect Full 5-Stage Audit Trace
                  <ArrowRight className="w-3.5 h-3.5 ml-1" />
                </button>
              )}
            </div>
          )}

          {!showDetails && latestResult.event_id && (
            <button
              type="button"
              onClick={() => onInspectEvent(latestResult.event_id!)}
              className="inline-flex items-center text-xs text-[#9b9b9b] hover:text-[#ececec]"
            >
              Inspect Full 5-Stage Audit Trace
              <ArrowRight className="w-3.5 h-3.5 ml-1" />
            </button>
          )}
        </div>
      )}

      {/* Minimal Recent History */}
      {history.length > 1 && (
        <div className="bg-[#171717] border border-white/10 rounded-xl overflow-hidden">
          <div className="px-4 py-2.5 border-b border-white/10 text-xs font-medium text-[#9b9b9b]">
            Recent Checks
          </div>
          <div className="divide-y divide-white/5">
            {history.slice(1).map((item) => (
              <div
                key={item.correlation_id}
                className="px-4 py-2.5 flex items-center justify-between text-xs hover:bg-[#212121]/60"
              >
                <div className="truncate pr-2 text-[#ececec]">
                  {item.destination_host}{' '}
                  <span className="text-[#9b9b9b]">· HTTP {item.proxy_http_status}</span>
                </div>
                <div className="flex items-center space-x-3 shrink-0">
                  <span
                    className={`font-medium ${
                      item.policy_decision === 'ALLOW'
                        ? 'text-emerald-400'
                        : item.policy_decision === 'WARN'
                        ? 'text-amber-400'
                        : 'text-rose-400'
                    }`}
                  >
                    {item.policy_decision}
                  </span>
                  {item.event_id && (
                    <button
                      type="button"
                      onClick={() => onInspectEvent(item.event_id!)}
                      className="text-[#9b9b9b] hover:text-white"
                    >
                      View
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
