export type PolicyDecision = 'ALLOW' | 'WARN' | 'BLOCK' | 'ESCALATE';

export type EnforcementStatus =
  | 'forwarded'
  | 'blocked'
  | 'warning_returned'
  | 'forwarded_with_warning'
  | 'escalated'
  | 'enforcement_failed'
  | 'not_applicable';

export type InspectionStatus =
  | 'inspected'
  | 'metadata_only'
  | 'unsupported_content_type'
  | 'unsupported_protocol'
  | 'body_too_large'
  | 'extraction_failed'
  | 'not_attempted'
  | 'analysis_unavailable';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type AgentRunStatus = 'completed' | 'skipped' | 'timed_out' | 'failed';

export interface EventSummary {
  event_id: string;
  correlation_id: string;
  timestamp_utc: string;
  source_type: string;
  method: string;
  scheme: string;
  destination_host: string;
  destination_port: number;
  sanitized_path: string;
  content_type: string;
  content_length: number;
  inspection_status: InspectionStatus;
  extraction_status?: string;
  pseudonymous_session_id: string | null;
  policy_decision: PolicyDecision | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  enforcement_status: EnforcementStatus | null;
}

export interface Finding {
  rule_id: string;
  detector_name: string;
  detector_version: string;
  category: string;
  severity: RiskLevel;
  confidence: number;
  redacted_evidence: string | null;
  metadata?: Record<string, unknown>;
}

export interface AgentRun {
  agent_name: string;
  status: AgentRunStatus;
  schema_version: string;
  started_at: string | null;
  completed_at: string | null;
  latency_ms: number | null;
  reason_codes: string[];
  limitations: string[];
  error_code: string | null;
}

export interface PolicyDecisionDetail {
  decision_id?: string;
  policy_decision: PolicyDecision;
  risk_score: number | null;
  risk_level: RiskLevel;
  matched_rule_ids: string[];
  reason_codes: string[];
  analysis_complete: boolean;
  explanation: string;
  policy_version: string;
  detector_version?: string;
  scoring_version?: string;
  analysis_latency_ms?: number;
  decided_at: string;
}

export interface EnforcementResultDetail {
  enforcement_id?: string;
  enforcement_status: EnforcementStatus;
  error_detail: string | null;
  executed_at: string;
  verified?: boolean;
}

export interface EventDetail extends Omit<EventSummary, 'policy_decision'> {
  schema_version: string;
  content_fingerprint?: string | null;
  metadata?: Record<string, unknown>;
  policy_decision: PolicyDecisionDetail | null;
  enforcement_result: EnforcementResultDetail | null;
  agent_runs: AgentRun[];
  findings: Finding[];
}

export interface EventQueryParams {
  limit?: number;
  offset?: number;
  policy_decision?: PolicyDecision | '';
  enforcement_status?: EnforcementStatus | '';
  inspection_status?: InspectionStatus | '';
  destination_host?: string;
  correlation_id?: string;
  sort_by?: 'timestamp_utc' | 'event_id' | 'correlation_id' | 'destination_host' | 'inspection_status';
  sort_order?: 'asc' | 'desc';
}

export interface EventQueryResponse {
  total: number;
  limit: number;
  offset: number;
  events: EventSummary[];
}

export interface PolicyRule {
  rule_id: string;
  name: string;
  description: string;
  rule_type: string;
  action: PolicyDecision;
  severity: RiskLevel;
  target: string;
  category: string;
  detector_id?: string | null;
  is_active: boolean;
}

export interface PolicyConfig {
  schema_version: string;
  policy_version: string;
  rules: PolicyRule[];
  failure_policy: {
    outage_decision: PolicyDecision;
    timeout_decision: PolicyDecision;
    invalid_schema_decision: PolicyDecision;
    incomplete_analysis_decision: PolicyDecision;
  };
  destination_classes: Record<string, string[]>;
}

export interface RegisteredAgentStatus {
  name: string;
  stage: number;
  is_optional: boolean;
  status: 'configured' | 'unconfigured';
}

export interface SystemStatus {
  status: string;
  environment: string;
  database_connected: boolean;
  audit_db_enabled: boolean;
  total_persisted_events: number;
  gateway_available?: boolean;
  gateway_host?: string;
  gateway_port?: number;
  destination_available?: boolean;
  destination_port?: number;
  registered_agents_count: number;
  registered_agents: RegisteredAgentStatus[];
  timestamp_utc: string;
}

export interface GatewayHealth {
  gateway_available: boolean;
  gateway_host: string;
  gateway_port: number;
  gateway_status: string;
  destination_available: boolean;
  destination_host: string;
  destination_port: number;
  analysis_api_status: string;
  failure_policy: string;
  error_detail: string | null;
  timestamp_utc: string;
}

export interface GatewaySubmitPayload {
  request_id?: string;
  session_id?: string;
  destination_host: string;
  path?: string;
  method?: 'POST' | 'GET';
  content_type?: string;
  payload: string;
}

export interface GatewayFileSubmitPayload {
  request_id?: string;
  session_id?: string;
  destination_host: string;
  filename: string;
  file_mime_type: string;
  content_base64: string;
}

export interface GatewaySubmitResult {
  correlation_id: string;
  event_id: string | null;
  destination_host: string;
  proxy_http_status: number;
  policy_decision: PolicyDecision | null;
  inspection_status: InspectionStatus | null;
  enforcement_status: EnforcementStatus | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  matched_rule_ids: string[];
  reason_codes: string[];
  explanation: string | null;
  warning_header: string | null;
  destination_receipt_status: string;
  destination_receipt_sha256: string | null;
  destination_receipt_bytes: number | null;
  gateway_response_detail: Record<string, unknown>;
  timestamp_utc: string;
}
