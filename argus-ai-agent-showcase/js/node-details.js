/**
 * ARGUS AI — Node Details & Specifications
 * Contains conceptual descriptions, inputs, outputs, logic, and schemas for all nodes.
 */

const NODE_DETAILS = {
  // ==========================================
  // SYSTEM OVERVIEW NODES
  // ==========================================
  "sys-ingress": {
    title: "HTTP Request Ingress & Proxy Interception",
    component: "mitmproxy Gateway (:8082)",
    type: "Ingress / Trigger",
    stage: "Pipeline Ingress",
    purpose: "Intercepts outbound corporate HTTP/HTTPS requests on the wire, streams the body up to a 1 MB cap, and dispatches event metadata to the analysis orchestrator.",
    inputs: ["Raw Client HTTP/HTTPS Request", "TLS Handshake / SNI", "Target URL & HTTP Headers"],
    logic: "Captures request stream. If payload <= 1 MB, extracts text transiently. Assigns a unique X-ARGUS-Request-ID and dispatches metadata and in-memory body to /api/v1/analyze.",
    outputs: ["Request Event Metadata (Method, Host, Port, Path, Headers)", "Transient In-Memory Payload Stream", "Correlation ID (e.g., req-99a8b7)"],
    invariants: [
      "Request body is held transiently in RAM only; never persisted to disk or databases.",
      "Tunnels without authorized TLS lab remain honestly marked as 'metadata_only'."
    ],
    sampleData: {
      "request_id": "req-2026-0819-x1",
      "method": "POST",
      "url": "http://127.0.0.1:8080/destination/synthetic",
      "headers": { "Content-Type": "application/json", "X-ARGUS-Session-ID": "sess-eng-441" },
      "body_bytes_transient": 96
    }
  },

  "sys-content": {
    title: "1. Content Inspection Agent",
    component: "ContentInspectionAgent (src/argus_ai/agents/content_agent.py)",
    type: "Parallel Evidence Agent (Stage 1)",
    stage: "Stage 1: Parallel Evidence Gathering",
    purpose: "Scans transient in-memory payload text using deterministic, linear-time regular expressions to detect synthetic secrets, PII, credentials, and sensitive markers.",
    inputs: ["Transient Payload Text (max 1 MB)", "Extracted Document Text (PDF/DOCX)", "Content-Type header"],
    logic: "Applies linear-time compiled regex patterns for synthetic keys (ARGUS_TEST_KEY_*), SSNs, credit cards, emails, and confidential keywords. Pre-redacts matched strings before output.",
    outputs: ["Finding Items List (type, severity, character_span)", "Inspection Status (inspected, unsupported_content_type)", "Pre-redacted evidence snippets"],
    invariants: [
      "Zero raw content persistence: raw text discarded immediately after scan.",
      "Regex is linear-time guaranteed to prevent ReDoS (Denial of Service).",
      "Evidence-only boundary: cannot enforce network actions."
    ],
    sampleData: {
      "inspection_status": "inspected",
      "findings_count": 1,
      "findings": [
        { "type": "synthetic_secret_key", "severity": "CRITICAL", "snippet": "ARGUS_TEST_KEY_****" }
      ]
    }
  },

  "sys-destination": {
    title: "2. Destination Trust Agent",
    component: "DestinationTrustAgent (src/argus_ai/agents/destination_trust.py)",
    type: "Parallel Evidence Agent (Stage 1)",
    stage: "Stage 1: Parallel Evidence Gathering",
    purpose: "Evaluates destination hostnames, IPs, and ports against local declarative enterprise trust catalogs and detects Punycode/homoglyph spoofing.",
    inputs: ["Destination Hostname / IP", "Destination Port & Protocol", "Local Enterprise Domain Catalog"],
    logic: "Normalizes hostnames, decodes Punycode, checks for Unicode homoglyphs (Cyrillic mimicry), and categorizes into approved, restricted, prohibited, or unknown.",
    outputs: ["Trust Classification (approved | restricted | prohibited | unknown)", "Homoglyph Anomaly Flag", "Domain Category"],
    invariants: [
      "Operates strictly on local policy lists; zero uninspected external DNS queries.",
      "Evidence-only: does not directly drop packets."
    ],
    sampleData: {
      "destination_host": "destination.internal",
      "trust_classification": "approved",
      "homoglyph_detected": false,
      "category": "internal_simulator"
    }
  },

  "sys-behavior": {
    title: "3. Behavior / Insider-Risk Agent",
    component: "BehaviorRiskAgent (src/argus_ai/agents/behavior_agent.py)",
    type: "Parallel Evidence Agent (Stage 1)",
    stage: "Stage 1: Parallel Evidence Gathering",
    purpose: "Analyzes traffic velocity and behavioral patterns for authorized pseudonymous sessions over a sliding 1-hour window.",
    inputs: ["Pseudonymized Session ID (X-ARGUS-Session-ID)", "Sliding 1-Hour Request Timestamps", "Session Warning History"],
    logic: "Calculates request frequency (req/min), detects rapid destination hopping, tracks repeated warnings, and checks off-hours activity. Emits an additive risk contribution (+0 to +30 pts).",
    outputs: ["Behavioral Anomaly Signals List", "Risk Score Contribution (+0 to +30 points)", "Request Velocity Metric"],
    invariants: [
      "Strictly rejects identifiable PII (emails, names, IP addresses) in session IDs.",
      "Behavioral signals contribute to risk score; never trigger network blocking independently."
    ],
    sampleData: {
      "session_id_hash": "sha256:4a7c...19",
      "requests_last_minute": 1,
      "anomaly_score_contribution": 0,
      "signals": []
    }
  },

  "sys-policy": {
    title: "4. Policy Evaluation Agent",
    component: "PolicyEvaluationAgent (src/argus_ai/agents/policy_evaluation.py)",
    type: "Declarative Synthesis Agent (Stage 2)",
    stage: "Stage 2: Declarative Policy Synthesis",
    purpose: "Consolidates Stage 1 findings (content, destination, behavior) and matches them against active declarative enterprise security policies.",
    inputs: ["Consolidated Stage 1 Findings", "Active Enterprise Policy Catalog (e.g. v2.4.0)", "Context Attributes"],
    logic: "Evaluates declarative rule conditions (equals, in, contains, gte). Distinguishes mandatory policies from advisory warnings. Emits recommended actions.",
    outputs: ["Matched Rule IDs (e.g., POL-MAND-SEC-001)", "Enforcement Tier (MANDATORY vs ADVISORY)", "Recommended Action (BLOCK | WARN | ALLOW | ESCALATE)"],
    invariants: [
      "Mandatory policy rules cannot be overridden by risk scores or AI reasoning.",
      "Produces structured findings; network enforcement authority rests strictly with the Decision Engine."
    ],
    sampleData: {
      "matched_rule_id": "POL-MAND-SEC-001",
      "rule_name": "Prohibit Outbound Secret Tokens",
      "enforcement_tier": "MANDATORY",
      "recommended_action": "BLOCK"
    }
  },

  "sys-risk": {
    title: "5. Risk Assessment Agent",
    component: "RiskAssessmentAgent (src/argus_ai/agents/risk_assessment.py)",
    type: "Calibrated Scoring Agent (Stage 3)",
    stage: "Stage 3: Composite Risk Calibration",
    purpose: "Computes a reproducible, calibrated 0–100 composite risk score using an additive risk rubric across content, destination, and behavioral signals.",
    inputs: ["Content Finding Severity Points (0-50)", "Destination Risk Points (0-30)", "Behavior Anomaly Points (0-30)"],
    logic: "Sums factor points into a calibrated 0–100 composite score. Maps score to bands: LOW (0–39), MEDIUM (40–69), HIGH (70–89), CRITICAL (90–100).",
    outputs: ["Calibrated Risk Score (0–100 integer)", "Risk Level (LOW | MEDIUM | HIGH | CRITICAL)", "Contributing Factor Breakdown Array"],
    invariants: [
      "High or critical risk scores alone NEVER trigger network BLOCK.",
      "Network blocking strictly requires a mandatory policy rule violation.",
      "Purely additive, deterministic arithmetic—no floating-point randomness."
    ],
    sampleData: {
      "risk_score": 85,
      "risk_level": "HIGH",
      "factors": [
        { "source": "content", "points": 75, "reason": "CRITICAL secret token" },
        { "source": "destination", "points": 0, "reason": "Approved internal host" },
        { "source": "behavior", "points": 10, "reason": "Baseline POST" }
      ]
    }
  },

  "sys-decision": {
    title: "6. Deterministic Decision Engine",
    component: "DeterministicDecisionEngine (src/argus_ai/orchestrator/decision_engine.py)",
    type: "Deterministic Authority (Stage 4) — NON-AI",
    stage: "Stage 4: Sole Decision Authority",
    purpose: "The sole, exclusive final authority for all policy decisions in ARGUS AI. Evaluates the strict 7-row Decision Precedence Table.",
    inputs: ["Policy Evaluation Rule Actions", "Composite Risk Score & Level", "Inspection Status Matrix & Failure Policies"],
    logic: "Evaluates the 7-row Decision Precedence Table top-to-bottom. The first matching row determines the authoritative policy_decision (ALLOW, WARN, BLOCK, ESCALATE).",
    outputs: ["Authoritative policy_decision (ALLOW | WARN | BLOCK | ESCALATE)", "Winning Precedence Row Index (1 to 7)", "Enforcement Instruction Dispatched to Proxy"],
    invariants: [
      "NOT AN AI AGENT. Hard deterministic Python code with 100% table-driven test coverage.",
      "Mandatory policies take absolute precedence over risk scores, agent opinions, and LLM text.",
      "Row 1: Synthetic Secret -> BLOCK (Mandatory); Row 7: Fallback -> ALLOW."
    ],
    sampleData: {
      "policy_decision": "BLOCK",
      "winning_row": 1,
      "rule_id": "POL-MAND-SEC-001",
      "precedence_rationale": "Mandatory secret leak prevention fired."
    }
  },

  "sys-explanation": {
    title: "7. Explanation Agent",
    component: "ExplanationAgent (src/argus_ai/agents/explanation.py)",
    type: "Audit & Transparency Agent (Stage 5)",
    stage: "Stage 5: Grounded Audit Transparency",
    purpose: "Constructs transparent, rule-grounded justifications citing exact rule IDs, matched findings, and risk levels for audit compliance and client warnings.",
    inputs: ["Authoritative policy_decision from Decision Engine", "Winning Precedence Row & Policy Rule IDs", "Pre-redacted Findings & Risk Factors"],
    logic: "Populates deterministic templates citing exact rule IDs and findings. If LLM paraphrasing is enabled, verifies that no new claims or secrets are added.",
    outputs: ["Grounded Audit Justification Text", "Rule Citation List", "User-Facing Warning Header (if WARN)"],
    invariants: [
      "Zero enforcement authority: explains the decision; does not make or modify it.",
      "Grounded in facts: hallucinated rules or reasons are strictly prevented.",
      "All sensitive tokens remain pre-redacted."
    ],
    sampleData: {
      "explanation_text": "Request blocked by mandatory policy POL-MAND-SEC-001 due to detected API credential.",
      "citations": ["POL-MAND-SEC-001", "DET-KEY-001"],
      "user_summary": "Sensitive credential upload prevented."
    }
  },

  "sys-enforcement": {
    title: "Network Enforcement & Receipt Verification",
    component: "mitmproxy Addon (:8082) & Destination Simulator (:8080)",
    type: "Enforcement Gateway",
    stage: "Enforcement Proof",
    purpose: "Executes the authoritative decision on the network connection and mathematically proves outcome via the independent destination receipt log.",
    inputs: ["Authoritative policy_decision (ALLOW | WARN | BLOCK | ESCALATE)", "Client Connection Handle"],
    logic: "ALLOW: forwards upstream cleanly. WARN: injects X-ARGUS-Warning and forwards. BLOCK: drops connection with HTTP 403 Forbidden. Destination simulator records SHA-256 receipt for delivered requests only.",
    outputs: ["HTTP Response to Client (200 OK / 403 Forbidden / 503 Outage)", "Destination Receipt Log SHA-256 entry (if forwarded)", "Audit Log Record"],
    invariants: [
      "Forwarding is proven only when the destination receipt log records the request ID.",
      "Blocking is proven only when destination confirms absence after positive control reachability check."
    ],
    sampleData: {
      "enforcement_status": "blocked",
      "http_status": 403,
      "destination_reached": false,
      "receipt_sha256": null
    }
  },

  // ==========================================
  // WORKFLOW 1: CONTENT INSPECTION AGENT
  // ==========================================
  "cnt-input": {
    title: "Request Content Input",
    component: "ContentInspectionAgent",
    type: "Input Node",
    purpose: "Receives raw in-memory request payload stream or extracted text payload from document worker.",
    inputs: ["In-memory HTTP request body (max 1 MB)", "Extracted text from PDF/DOCX subprocess", "Content-Type header"],
    logic: "Verifies payload presence and measures byte length. Enforces in-memory boundary—does not write to temporary disk files.",
    outputs: ["Raw Byte Buffer", "Reported MIME Type", "Byte Size"],
    invariants: ["Payload text remains strictly in RAM; never logged."],
    sampleData: { "payload_bytes": 104, "content_type": "application/json", "buffer_status": "in_memory" }
  },

  "cnt-check": {
    title: "Content Availability Check",
    component: "ContentInspectionAgent",
    type: "Conditional Branch Node",
    purpose: "Determines whether inspectable body content is present and within supported limits.",
    inputs: ["Byte Size", "MIME Type", "HTTP Method"],
    logic: "Checks if payload > 0 bytes, <= 1MB cap, and MIME type is text-based (JSON, XML, plain, form). If missing or binary tunnel, routes to Metadata Only branch.",
    outputs: ["Branch: Content Available", "Branch: Inspection Unavailable / Metadata Only"],
    invariants: ["Uninspected payloads are NEVER classified as inspected or clean."],
    sampleData: { "is_inspectable": true, "size_within_cap": true, "mime_supported": true }
  },

  "cnt-unavail": {
    title: "Inspection Unavailable / Metadata Only",
    component: "ContentInspectionAgent",
    type: "Alternative Exit Node",
    purpose: "Handles cases where body content cannot be inspected (e.g., streaming, body too large, encrypted tunnel without TLS proxy).",
    inputs: ["Reason Code (e.g. body_too_large, unsupported_content_type)"],
    logic: "Marks inspection_status as 'metadata_only', 'body_too_large', or 'unsupported_content_type'. Flags downstream policy engine for restricted-route checks.",
    outputs: ["Inspection Status: metadata_only", "Limitation Code"],
    invariants: ["Honest reporting: never claims traffic is safe when uninspected."],
    sampleData: { "inspection_status": "metadata_only", "reason": "unsupported_protocol" }
  },

  "cnt-norm": {
    title: "Content Normalization",
    component: "ContentInspectionAgent",
    type: "Processing Node",
    purpose: "Prepares supported text for deterministic inspection by normalizing encodings and whitespace.",
    inputs: ["Raw Text Buffer", "Character Encoding (UTF-8 / Latin-1)"],
    logic: "Decodes bytes safely with replacement characters for invalid sequences. Normalizes line breaks and decodes common URL-percent encodings.",
    outputs: ["Normalized Character String", "Decoded Length"],
    invariants: ["Normalization runs in linear time; cannot hang worker threads."],
    sampleData: { "normalized_chars": 96, "encoding": "utf-8", "url_decoded": true }
  },

  "cnt-detect": {
    title: "Sensitive Information Detection",
    component: "ContentInspectionAgent",
    type: "Detection Engine Node",
    purpose: "Scans normalized text across multiple sensitive entity detectors using deterministic regex.",
    inputs: ["Normalized Text String", "Configured Detector Registry"],
    logic: "Executes regex patterns for: 1. Synthetic API keys (ARGUS_TEST_KEY_*), 2. PII (SSNs, credit cards), 3. Corporate confidential markers, 4. Email addresses.",
    outputs: ["Raw Detector Hits", "Token Spans", "Pattern IDs (e.g. DET-KEY-001)"],
    invariants: ["Linear-time regular expressions guarantee immunity to ReDoS attacks."],
    sampleData: { "hits": [{ "pattern_id": "DET-KEY-001", "span": [41, 79], "category": "secret_key" }] }
  },

  "cnt-classify": {
    title: "Evidence Classification & Redaction",
    component: "ContentInspectionAgent",
    type: "Classification Node",
    purpose: "Classifies findings by category and severity (CRITICAL, HIGH, MEDIUM, LOW) and pre-redacts sensitive tokens.",
    inputs: ["Raw Detector Hits", "Severity Mapping Rules"],
    logic: "Assigns severity levels. Immediately replaces sensitive characters with asterisks (e.g. ARGUS_TEST_KEY_****) so plaintext secrets never leave the agent boundary.",
    outputs: ["Structured Finding Items", "Pre-redacted Snippets", "Severity Rankings"],
    invariants: ["Plaintext credentials never leave the Content Inspection Agent."],
    sampleData: { "type": "synthetic_secret_key", "severity": "CRITICAL", "redacted_snippet": "ARGUS_TEST_KEY_********" }
  },

  "cnt-output": {
    title: "Inspection Findings Output",
    component: "ContentInspectionAgent",
    type: "Agent Output Node",
    purpose: "Emits schema-validated Pydantic findings payload to the analysis orchestrator for downstream consumption.",
    inputs: ["Structured Finding Items", "Inspection Status"],
    logic: "Constructs ContentAgentOutput Pydantic schema including execution duration, findings array, and inspection status flag.",
    outputs: ["ContentAgentOutput (Pydantic Schema)", "Downstream Dispatch"],
    invariants: ["Evidence only: Content Agent never commands network drops."],
    sampleData: { "agent": "ContentInspectionAgent", "inspection_status": "inspected", "findings_count": 1, "duration_ms": 1.2 }
  },

  // ==========================================
  // WORKFLOW 2: DESTINATION TRUST AGENT
  // ==========================================
  "dst-input": {
    title: "Destination Metadata Input",
    component: "DestinationTrustAgent",
    type: "Input Node",
    purpose: "Receives target connection metadata from intercepted request headers and transport connection.",
    inputs: ["Host header", "Target IP address", "Port & Protocol (HTTP / HTTPS / CONNECT)"],
    logic: "Extracts target host, strips port numbers if combined, and identifies IP versus hostname.",
    outputs: ["Raw Target Hostname", "Destination Port", "Transport Protocol"],
    invariants: ["Operates on request headers and SNI; no external network queries."],
    sampleData: { "raw_host": "destination.internal:8080", "port": 8080, "protocol": "HTTP" }
  },

  "dst-norm": {
    title: "Domain Normalization & Homoglyph Defense",
    component: "DestinationTrustAgent",
    type: "Normalization Node",
    purpose: "Normalizes hostnames and detects Unicode homoglyph spoofing (lookalikes).",
    inputs: ["Raw Target Hostname"],
    logic: "Converts to lowercase, removes trailing dots, decodes Punycode (xn--), and checks characters against confusable tables (e.g. Cyrillic 'а' vs Latin 'a').",
    outputs: ["Canonical Hostname", "Homoglyph Anomaly Detected (true/false)", "Punycode Decoded String"],
    invariants: ["Catches lookalike domains that attempt to mimic corporate partner services."],
    sampleData: { "canonical_host": "destination.internal", "homoglyph_detected": false, "punycode": null }
  },

  "dst-check": {
    title: "Metadata Completeness Check",
    component: "DestinationTrustAgent",
    type: "Conditional Branch Node",
    purpose: "Checks whether destination metadata is valid and resolvable in the local catalog.",
    inputs: ["Canonical Hostname"],
    logic: "If host header is missing, corrupted, or unparsable, routes to Missing Metadata branch.",
    outputs: ["Branch: Valid Hostname", "Branch: Missing / Insufficient Metadata"],
    invariants: ["Missing destination metadata is treated as suspicious."],
    sampleData: { "has_valid_host": true }
  },

  "dst-unavail": {
    title: "Insufficient Destination Metadata",
    component: "DestinationTrustAgent",
    type: "Alternative Exit Node",
    purpose: "Handles requests with missing or corrupted destination headers.",
    inputs: ["Invalid Host Token"],
    logic: "Flags trust_classification as 'unknown', emits risk indicator 'missing_host_metadata'.",
    outputs: ["Classification: unknown", "Risk Signal: missing_metadata"],
    invariants: ["Defaults to cautious classification."],
    sampleData: { "trust_classification": "unknown", "error": "missing_host" }
  },

  "dst-classify": {
    title: "Destination Classification",
    component: "DestinationTrustAgent",
    type: "Catalog Matching Node",
    purpose: "Matches canonical host against local enterprise domain catalog trust tiers.",
    inputs: ["Canonical Hostname", "Local Enterprise Domain Catalog"],
    logic: "Matches exact host, domain suffix, or CIDR block against 4 tiers: approved (partners/internal), restricted (cloud storage), prohibited (malicious/embargoed), or unknown.",
    outputs: ["Trust Tier (approved | restricted | prohibited | unknown)", "Catalog Category (internal, partner, cloud_share)"],
    invariants: ["Zero uninspected external DNS queries; operates strictly on local catalog."],
    sampleData: { "trust_tier": "approved", "category": "internal_simulator", "matched_entry": "127.0.0.1" }
  },

  "dst-eval": {
    title: "Trust Indicator Evaluation",
    component: "DestinationTrustAgent",
    type: "Evaluation Node",
    purpose: "Synthesizes trust indicators and lookalike flags into security indicators.",
    inputs: ["Trust Tier", "Homoglyph Anomaly Flag", "Destination Port"],
    logic: "Evaluates risk combinations (e.g., non-standard ports on external hosts, unknown cloud sharing services).",
    outputs: ["Indicator List (e.g. homoglyph_spoof, unknown_external_service)", "Risk Weight"],
    invariants: ["Evidence only; does not block traffic."],
    sampleData: { "indicators": ["internal_authorized_port"], "risk_weight": 0 }
  },

  "dst-output": {
    title: "Destination Findings Output",
    component: "DestinationTrustAgent",
    type: "Agent Output Node",
    purpose: "Emits DestinationAgentOutput Pydantic finding to the orchestrator.",
    inputs: ["Trust Classification", "Category", "Homoglyph Flag", "Indicators"],
    logic: "Serializes structured finding with execution metrics for policy evaluation and risk assessment.",
    outputs: ["DestinationAgentOutput (Pydantic Schema)", "Downstream Dispatch"],
    invariants: ["Provides evidence for policy engine; has no direct enforcement power."],
    sampleData: { "agent": "DestinationTrustAgent", "trust_classification": "approved", "homoglyph_detected": false }
  },

  // ==========================================
  // WORKFLOW 3: BEHAVIOR / INSIDER-RISK AGENT
  // ==========================================
  "beh-input": {
    title: "Activity Event Input",
    component: "BehaviorRiskAgent",
    type: "Input Node",
    purpose: "Receives session telemetry and current request event timestamp.",
    inputs: ["X-ARGUS-Session-ID header", "Request Timestamp", "Current Destination Host"],
    logic: "Extracts pseudonymous session ID. Validates format to ensure no personal identities are used.",
    outputs: ["Session Identifier Token", "Event Timestamp", "Target Host"],
    invariants: ["Rejects emails, names, or IPs in session IDs to preserve user privacy."],
    sampleData: { "session_id": "sess-usr-dev-9182", "timestamp": "2026-10-17T05:55:01Z" }
  },

  "beh-norm": {
    title: "Event Normalization & Privacy Filter",
    component: "BehaviorRiskAgent",
    type: "Privacy & Normalization Node",
    purpose: "Hashes session identifier and validates pseudonymity.",
    inputs: ["Session Identifier Token"],
    logic: "Computes SHA-256 pseudonym hash. Checks against sliding-window state store in RAM.",
    outputs: ["Pseudonymous Session Hash", "Window Context"],
    invariants: ["Raw identifiable strings are stripped before storage."],
    sampleData: { "session_hash": "sha256:d8a9...e3", "window_start": "2026-10-17T04:55:01Z" }
  },

  "beh-pattern": {
    title: "Activity Pattern Analysis",
    component: "BehaviorRiskAgent",
    type: "Sliding-Window Analyzer Node",
    purpose: "Analyzes request sequence history over a 1-hour sliding memory window.",
    inputs: ["Pseudonymous Session Hash", "1-Hour Sliding Window History"],
    logic: "Computes current velocity (requests per minute), unique destination count in last 10 minutes, and recent policy warning count.",
    outputs: ["Requests in Last Minute", "Distinct Destinations Count", "Recent Warning Count"],
    invariants: ["Window state is bounded in-memory; automatically evicts records older than 1 hour."],
    sampleData: { "requests_last_minute": 1, "destinations_10min": 1, "sliding_warnings": 0 }
  },

  "beh-signals": {
    title: "Suspicious Signal Identification",
    component: "BehaviorRiskAgent",
    type: "Signal Detection Node",
    purpose: "Identifies anomalous behavioral signals indicative of automated scraping or insider exfiltration.",
    inputs: ["Requests in Last Minute", "Distinct Destinations Count", "Corporate Operating Hours"],
    logic: "Evaluates: 1. Request burst (>10 req/min), 2. Rapid destination hopping (>3 unapproved hosts in 5 min), 3. Repeated attempts after warning, 4. Off-hours activity.",
    outputs: ["Triggered Behavioral Signal Flags (burst_detected, rapid_switching, off_hours)"],
    invariants: ["Signals represent behavioral deviations, not confirmed maliciousness."],
    sampleData: { "burst_detected": false, "rapid_switching": false, "off_hours": false }
  },

  "beh-severity": {
    title: "Signal Severity Assessment",
    component: "BehaviorRiskAgent",
    type: "Scoring Node",
    purpose: "Calculates the additive risk contribution points (+0 to +30 points max).",
    inputs: ["Triggered Behavioral Signal Flags"],
    logic: "Applies bounded scoring rubric: +10 pts for burst rate, +15 pts for rapid switching, +10 pts for off-hours access. Caps total contribution at +30.0 points.",
    outputs: ["Additive Risk Contribution (+0 to +30 points)", "Behavioral Severity Ranking"],
    invariants: ["Additive contribution cannot exceed 30 points to prevent behavioral false-positive blocking."],
    sampleData: { "anomaly_score_contribution": 0, "max_cap": 30 }
  },

  "beh-output": {
    title: "Behavior Findings Output",
    component: "BehaviorRiskAgent",
    type: "Agent Output Node",
    purpose: "Emits BehaviorAgentOutput Pydantic schema to orchestrator for risk scoring and policy matching.",
    inputs: ["Anomaly Score Contribution", "Signal Flags List", "Velocity Metrics"],
    logic: "Constructs structured Pydantic payload containing findings and metrics.",
    outputs: ["BehaviorAgentOutput (Pydantic Schema)", "Downstream Dispatch"],
    invariants: ["Behavior signals are advisory; they never command network blocking independently."],
    sampleData: { "agent": "BehaviorRiskAgent", "anomaly_score_contribution": 0, "signals_count": 0 }
  },

  // ==========================================
  // WORKFLOW 4: POLICY EVALUATION AGENT
  // ==========================================
  "pol-input": {
    title: "Policy Evaluation Input",
    component: "PolicyEvaluationAgent",
    type: "Input Node",
    purpose: "Receives consolidated Stage 1 findings (content, destination, behavior) from the orchestrator.",
    inputs: ["Content Findings (entities, severity)", "Destination Trust Classification", "Behavior Anomaly Signals"],
    logic: "Validates schema integrity of all incoming Stage 1 findings and merges them into a uniform evaluation context.",
    outputs: ["Unified Policy Evaluation Context"],
    invariants: ["Waits for all parallel Stage 1 agents to emit findings before evaluation."],
    sampleData: { "content_findings": 1, "destination_tier": "approved", "behavior_signals": 0 }
  },

  "pol-context": {
    title: "Evidence & Context Collection",
    component: "PolicyEvaluationAgent",
    type: "Context Aggregator Node",
    purpose: "Extracts evaluation attributes into declarative condition variables.",
    inputs: ["Unified Policy Evaluation Context", "User Role & Tags"],
    logic: "Maps entity types to attribute keys (e.g. has_synthetic_secret=True, destination_tier='approved', burst_velocity=False).",
    outputs: ["Normalized Policy Evaluation Attributes"],
    invariants: ["All attributes are derived strictly from deterministic Stage 1 findings."],
    sampleData: { "has_synthetic_secret": true, "dest_prohibited": false, "inspection_status": "inspected" }
  },

  "pol-select": {
    title: "Applicable Policy Selection",
    component: "PolicyEvaluationAgent",
    type: "Policy Catalog Node",
    purpose: "Retrieves active versioned security policies from the enterprise policy store.",
    inputs: ["Active Policy Version (e.g. v2.4.0)", "Policy Store Catalog"],
    logic: "Loads active declarative security rules. Ensures version-stamped auditability for all rule evaluations.",
    outputs: ["Active Policy Ruleset", "Policy Version Stamp"],
    invariants: ["Only active, approved policy versions are evaluated; uncommitted drafts are ignored."],
    sampleData: { "policy_version": "v2.4.0", "active_rules_count": 14 }
  },

  "pol-match": {
    title: "Policy Rule Matching",
    component: "PolicyEvaluationAgent",
    type: "Rule Evaluation Engine Node",
    purpose: "Evaluates declarative rule predicates (equals, in, contains, gte) against context attributes.",
    inputs: ["Active Policy Ruleset", "Normalized Policy Evaluation Attributes"],
    logic: "Executes condition matching. Example: IF content.has_synthetic_secret == True THEN match POL-MAND-SEC-001.",
    outputs: ["Matched Policy Rules List", "Unmatched Rules List"],
    invariants: ["Declarative matching is fully deterministic and auditable."],
    sampleData: { "matched_rule_id": "POL-MAND-SEC-001", "rule_name": "Zero-Tolerance Secret Leak" }
  },

  "pol-assess": {
    title: "Policy Violation Assessment",
    component: "PolicyEvaluationAgent",
    type: "Violation Classifier Node",
    purpose: "Differentiates MANDATORY policy restrictions from ADVISORY policies.",
    inputs: ["Matched Policy Rules List"],
    logic: "Classifies enforcement tier: MANDATORY (must be enforced by Decision Engine, e.g. secret leaks) vs ADVISORY (warning header or audit logging).",
    outputs: ["Enforcement Tier (MANDATORY vs ADVISORY)", "Recommended Action (BLOCK | WARN | ESCALATE | ALLOW)"],
    invariants: ["Mandatory policies cannot be overridden by low risk scores or AI reasoning."],
    sampleData: { "enforcement_tier": "MANDATORY", "recommended_action": "BLOCK", "override_allowed": false }
  },

  "pol-output": {
    title: "Policy Evaluation Output",
    component: "PolicyEvaluationAgent",
    type: "Agent Output Node",
    purpose: "Emits PolicyEvaluationOutput to orchestrator for the Deterministic Decision Engine.",
    inputs: ["Matched Rule IDs", "Recommended Action", "Enforcement Tier"],
    logic: "Constructs Pydantic schema containing all matched rule citations and recommended actions.",
    outputs: ["PolicyEvaluationOutput (Pydantic Schema)", "Downstream Dispatch to Decision Engine"],
    invariants: ["Policy Evaluation reports policy results; Decision Engine makes the authoritative decision."],
    sampleData: { "agent": "PolicyEvaluationAgent", "rule_id": "POL-MAND-SEC-001", "recommended_action": "BLOCK" }
  },

  // ==========================================
  // WORKFLOW 5: RISK ASSESSMENT AGENT
  // ==========================================
  "rsk-input": {
    title: "Risk Assessment Input",
    component: "RiskAssessmentAgent",
    type: "Input Node",
    purpose: "Receives raw findings from the 3 parallel Stage 1 agents.",
    inputs: ["Content Findings", "Destination Classification", "Behavior Anomaly Signals"],
    logic: "Extracts individual risk-contributing factors into parallel calculation channels.",
    outputs: ["Content Risk Channel", "Destination Risk Channel", "Behavior Risk Channel"],
    invariants: ["Waits for Stage 1 evidence before computing composite score."],
    sampleData: { "content_findings_ready": true, "destination_ready": true, "behavior_ready": true }
  },

  "rsk-content": {
    title: "Content Risk Signals",
    component: "RiskAssessmentAgent",
    type: "Parallel Channel Node",
    purpose: "Calculates risk points derived from detected sensitive entities in content.",
    inputs: ["Detected Sensitive Entities List"],
    logic: "Assigns points: CRITICAL secret token = 75 pts, SSN/Credit Card = 50 pts, Internal keyword = 25 pts, Clean = 0 pts.",
    outputs: ["Content Risk Points (0–75)"],
    invariants: ["Points are additive and bounded."],
    sampleData: { "content_points": 75, "reason": "CRITICAL secret token" }
  },

  "rsk-destination": {
    title: "Destination Risk Signals",
    component: "RiskAssessmentAgent",
    type: "Parallel Channel Node",
    purpose: "Calculates risk points derived from destination trustworthiness.",
    inputs: ["Destination Trust Tier", "Homoglyph Flag"],
    logic: "Assigns points: Prohibited host = 50 pts, Unknown/Unvetted = 28 pts, Homoglyph detected = +30 pts, Approved host = 0 pts.",
    outputs: ["Destination Risk Points (0–50)"],
    invariants: ["Derived from local catalog only."],
    sampleData: { "destination_points": 0, "reason": "Approved internal host" }
  },

  "rsk-behavior": {
    title: "Behavior Risk Signals",
    component: "RiskAssessmentAgent",
    type: "Parallel Channel Node",
    purpose: "Ingests the additive risk points computed by the Behavior Agent.",
    inputs: ["Behavior Anomaly Points (+0 to +30)"],
    logic: "Ingests points: High velocity burst = +10 to +25 pts, Rapid switching = +15 pts, Normal baseline = 0 pts.",
    outputs: ["Behavior Risk Points (0–30)"],
    invariants: ["Hard cap at +30 points maximum."],
    sampleData: { "behavior_points": 10, "reason": "Baseline POST" }
  },

  "rsk-check": {
    title: "Evidence Completeness Check",
    component: "RiskAssessmentAgent",
    type: "Conditional Branch Node",
    purpose: "Verifies if all necessary inspection evidence is available for calibrated scoring.",
    inputs: ["Content Channel", "Destination Channel", "Behavior Channel"],
    logic: "If payload was uninspected (e.g. streaming or body too large), routes to Incomplete Evidence branch.",
    outputs: ["Branch: Complete Evidence", "Branch: Incomplete / Limited Evidence"],
    invariants: ["Uninspected channels are explicitly marked; never assumed zero risk."],
    sampleData: { "all_channels_complete": true }
  },

  "rsk-incomp": {
    title: "Incomplete Evidence Assessment",
    component: "RiskAssessmentAgent",
    type: "Alternative Exit Node",
    purpose: "Handles cases where inspection was partial or metadata-only.",
    inputs: ["Missing Channel Flags"],
    logic: "Flags assessment as 'limited'. Calculates score based on available destination and behavior signals.",
    outputs: ["Limited Risk Score", "Evidence Limitation Warning"],
    invariants: ["Reports uncertainty transparently to the Decision Engine."],
    sampleData: { "risk_assessment_limited": true, "reason": "body_uninspected" }
  },

  "rsk-aggregate": {
    title: "Risk Factor Aggregation",
    component: "RiskAssessmentAgent",
    type: "Aggregation Engine Node",
    purpose: "Aggregates points across all 3 channels into a single composite calibrated score.",
    inputs: ["Content Points", "Destination Points", "Behavior Points"],
    logic: "Applies additive rubric formula: score = min(100, content_pts + destination_pts + behavior_pts).",
    outputs: ["Calibrated Composite Score (0–100 integer)", "Factor Contribution Breakdown Array"],
    invariants: ["Deterministic arithmetic ensures 100% reproducible scoring across identical inputs."],
    sampleData: { "total_score": 85, "formula": "75 (content) + 0 (destination) + 10 (behavior) = 85" }
  },

  "rsk-category": {
    title: "Risk Score & Category Mapping",
    component: "RiskAssessmentAgent",
    type: "Categorization Node",
    purpose: "Maps composite numerical score to calibrated risk bands.",
    inputs: ["Calibrated Composite Score (0–100)"],
    logic: "Maps score: 0–39 -> LOW, 40–69 -> MEDIUM, 70–89 -> HIGH, 90–100 -> CRITICAL.",
    outputs: ["Risk Category (LOW | MEDIUM | HIGH | CRITICAL)"],
    invariants: ["High or critical risk scores alone NEVER trigger network blocking (BLOCK)."],
    sampleData: { "score": 85, "category": "HIGH" }
  },

  "rsk-output": {
    title: "Risk Assessment Output",
    component: "RiskAssessmentAgent",
    type: "Agent Output Node",
    purpose: "Emits RiskAssessmentOutput Pydantic schema to orchestrator for the Decision Engine.",
    inputs: ["Composite Score", "Risk Category", "Factor Breakdown"],
    logic: "Serializes structured payload containing calibrated score, category, and audit factors.",
    outputs: ["RiskAssessmentOutput (Pydantic Schema)", "Downstream Dispatch to Decision Engine"],
    invariants: ["Risk score serves as supporting evidence; does not replace mandatory policy enforcement."],
    sampleData: { "agent": "RiskAssessmentAgent", "risk_score": 85, "risk_level": "HIGH" }
  },

  // ==========================================
  // WORKFLOW 6: DETERMINISTIC DECISION ENGINE
  // ==========================================
  "dec-input": {
    title: "Decision Request Input",
    component: "DeterministicDecisionEngine",
    type: "Input Node",
    purpose: "Receives inputs from Policy Evaluation Agent, Risk Assessment Agent, and Inspection Status Matrix.",
    inputs: ["Policy Evaluation Rule Matches", "Calibrated Risk Score & Level", "Inspection Status Matrix Flags"],
    logic: "Validates that all upstream findings are present and prepares to evaluate the Decision Precedence Table.",
    outputs: ["Unified Decision Input Record"],
    invariants: ["NOT AN AI AGENT. Hard deterministic logic."],
    sampleData: { "policy_rules_count": 1, "risk_score": 85, "inspection_status": "inspected" }
  },

  "dec-policy": {
    title: "Policy Result Evaluation",
    component: "DeterministicDecisionEngine",
    type: "Precedence Evaluator Node",
    purpose: "Checks declarative policy matches against high-priority precedence rows.",
    inputs: ["Policy Evaluation Rule Matches"],
    logic: "Extracts matched rule IDs and their enforcement tiers (MANDATORY vs ADVISORY).",
    outputs: ["Mandatory Violations List", "Advisory Matches List"],
    invariants: ["Mandatory rules take precedence over risk scores and LLM opinions."],
    sampleData: { "mandatory_violations": ["POL-MAND-SEC-001"], "advisory_matches": [] }
  },

  "dec-mand-check": {
    title: "Mandatory Rule Check (Rows 1–3)",
    component: "DeterministicDecisionEngine",
    type: "Precedence Gate Node",
    purpose: "Evaluates Decision Precedence Table Rows 1, 2, and 3.",
    inputs: ["Mandatory Violations List", "Detected Secret Tokens", "Prohibited Destination Flag"],
    logic: "Row 1: Synthetic secret detected -> BLOCK. Row 2: Prohibited destination -> BLOCK. Row 3: Mandatory declarative rule -> BLOCK. If matched, terminates evaluation immediately.",
    outputs: ["Immediate Mandatory BLOCK (if matched)", "Continue to Row 4 (if clean)"],
    invariants: ["If a mandatory policy fires, evaluation stops immediately with BLOCK."],
    sampleData: { "matched_row_1": true, "immediate_block": true, "winning_row": 1 }
  },

  "dec-risk-eval": {
    title: "Risk Assessment Evaluation (Row 6)",
    component: "DeterministicDecisionEngine",
    type: "Precedence Evaluator Node",
    purpose: "Evaluates calibrated risk score against threshold tiers when no mandatory rule fired.",
    inputs: ["Calibrated Risk Score", "Advisory Policy Rules"],
    logic: "If risk score >= 70 (HIGH) or advisory anomaly policy matched, triggers WARN or ESCALATE. Never triggers BLOCK.",
    outputs: ["Advisory Action (WARN | ESCALATE)"],
    invariants: ["Risk score threshold alone NEVER triggers BLOCK; triggers WARN or ESCALATE only."],
    sampleData: { "score": 85, "threshold_action": "WARN_OR_ESCALATE" }
  },

  "dec-precedence": {
    title: "Decision Precedence Resolution",
    component: "DeterministicDecisionEngine",
    type: "7-Row Table Resolver Node",
    purpose: "Resolves the 7-row Decision Precedence Table top-to-bottom to produce the sole final decision.",
    inputs: ["Rows 1–3 Evaluation", "Row 4 Inspection Status", "Row 5 Failure Policy", "Row 6 Risk Rubric", "Row 7 Fallback"],
    logic: "Selects the first matching row: Row 1-3 -> BLOCK, Row 4 -> BLOCK/ESCALATE, Row 5 -> BLOCK, Row 6 -> WARN/ESCALATE, Row 7 -> ALLOW.",
    outputs: ["Authoritative policy_decision (ALLOW | WARN | BLOCK | ESCALATE)", "Winning Row Number"],
    invariants: ["Deterministic Decision Engine has final exclusive authority; cannot be overridden."],
    sampleData: { "policy_decision": "BLOCK", "winning_row": 1 }
  },

  "dec-output": {
    title: "Final Decision Output",
    component: "DeterministicDecisionEngine",
    type: "Decision Switch Node",
    purpose: "Dispatches the authoritative security decision across 4 distinct outcome branches.",
    inputs: ["Authoritative policy_decision", "Winning Row Number"],
    logic: "Routes execution to the corresponding network action branch: ALLOW, WARN, BLOCK, or ESCALATE.",
    outputs: ["Branch: ALLOW", "Branch: WARN", "Branch: BLOCK", "Branch: ESCALATE"],
    invariants: ["Produces one and only one authoritative policy decision."],
    sampleData: { "decision": "BLOCK", "active_branch": "BLOCK" }
  },

  "dec-branch-allow": {
    title: "Outcome: ALLOW (Clean Forward)",
    component: "mitmproxy Gateway",
    type: "Outcome Branch Node",
    purpose: "Permits legitimate, low-risk business traffic to reach the destination cleanly.",
    inputs: ["ALLOW Decision Signal"],
    logic: "Forwards HTTP request upstream to target server. Destination simulator logs SHA-256 receipt.",
    outputs: ["HTTP 200 OK Response to Client", "Destination Simulator Receipt Log Entry"],
    invariants: ["Proven by destination SHA-256 receipt log."],
    sampleData: { "http_status": 200, "forwarded": true, "receipt_logged": true }
  },

  "dec-branch-warn": {
    title: "Outcome: WARN (Warning Header Injected)",
    component: "mitmproxy Gateway",
    type: "Outcome Branch Node",
    purpose: "Allows traffic with elevated advisory risk while injecting warning headers and logging alerts.",
    inputs: ["WARN Decision Signal", "Advisory Warning Reason"],
    logic: "Injects X-ARGUS-Warning and X-ARGUS-Risk-Score headers, forwards traffic upstream, and logs SOC alert.",
    outputs: ["HTTP 200 OK with X-ARGUS-Warning Header", "SOC Alert Log Record"],
    invariants: ["Alerts user and SOC without dropping legitimate business requests."],
    sampleData: { "http_status": 200, "warning_header": "X-ARGUS-Warning: Insider-Risk-Velocity-Exceeded" }
  },

  "dec-branch-block": {
    title: "Outcome: BLOCK (Connection Dropped)",
    component: "mitmproxy Gateway",
    type: "Outcome Branch Node",
    purpose: "Immediately drops the network connection to prevent data exfiltration or policy violations.",
    inputs: ["BLOCK Decision Signal", "Matched Mandatory Rule ID"],
    logic: "Terminates connection on the proxy wire. Returns HTTP 403 Forbidden with policy error payload. ZERO bytes reach destination.",
    outputs: ["HTTP 403 Forbidden Response to Client", "Zero Destination Receipt Recorded"],
    invariants: ["Proven by zero bytes reaching destination simulator and confirmed absence in receipt log."],
    sampleData: { "http_status": 403, "error": "Forbidden", "policy_decision": "BLOCK", "rule_id": "POL-MAND-SEC-001" }
  },

  "dec-branch-escalate": {
    title: "Outcome: ESCALATE (Quarantined for Review)",
    component: "mitmproxy Gateway",
    type: "Outcome Branch Node",
    purpose: "Holds request in quarantine queue for human security analyst (SOC) triage.",
    inputs: ["ESCALATE Decision Signal"],
    logic: "Holds request connection in bounded quarantine or returns quarantine ticket to client for SOC review.",
    outputs: ["HTTP 403 or Ticket ID", "SOC Triage Queue Entry"],
    invariants: ["Used for ambiguous or high-risk activity requiring human authorization."],
    sampleData: { "status": "quarantined", "ticket_id": "TICK-9941-ESCALATE" }
  },

  // ==========================================
  // WORKFLOW 7: EXPLANATION AGENT
  // ==========================================
  "exp-input": {
    title: "Final Decision Input",
    component: "ExplanationAgent",
    type: "Input Node",
    purpose: "Receives the authoritative decision reached by the Deterministic Decision Engine.",
    inputs: ["Authoritative policy_decision (ALLOW | WARN | BLOCK | ESCALATE)", "Winning Precedence Row Index"],
    logic: "Accepts the decision as immutable fact. Does not re-evaluate or challenge the decision.",
    outputs: ["Immutable Decision Context"],
    invariants: ["Explanation Agent has zero authority to alter the decision."],
    sampleData: { "policy_decision": "BLOCK", "winning_row": 1 }
  },

  "exp-evidence": {
    title: "Approved Evidence Collection",
    component: "ExplanationAgent",
    type: "Evidence Collector Node",
    purpose: "Collects sanitized finding items, matched rule IDs, and risk factors from upstream agents.",
    inputs: ["Pre-redacted Findings", "Matched Rule IDs", "Risk Rubric Factors"],
    logic: "Filters out internal trace details, keeping only human-relevant security facts and rule citations.",
    outputs: ["Sanitized Audit Evidence Record"],
    invariants: ["Sensitive credentials remain pre-redacted (e.g. ARGUS_TEST_KEY_****)."],
    sampleData: { "citations": ["POL-MAND-SEC-001", "DET-KEY-001"], "findings_count": 1 }
  },

  "exp-context": {
    title: "Decision Context Preparation",
    component: "ExplanationAgent",
    type: "Context Builder Node",
    purpose: "Structures evidence into explanatory slots (Reason, Rule, Evidence, Next Steps).",
    inputs: ["Sanitized Audit Evidence Record", "Decision Label"],
    logic: "Assembles context parameters for template filling or LLM paraphrasing.",
    outputs: ["Prepared Explanation Slots"],
    invariants: ["Slots are grounded strictly in recorded deterministic evidence."],
    sampleData: { "action": "blocked", "cause": "credential_detected", "policy": "POL-MAND-SEC-001" }
  },

  "exp-generate": {
    title: "Explanation Generation",
    component: "ExplanationAgent",
    type: "Synthesis Engine Node",
    purpose: "Generates clear, human-readable justification citing exact rule IDs and findings.",
    inputs: ["Prepared Explanation Slots", "Deterministic Template / Safe LLM Paraphraser"],
    logic: "Selects template corresponding to outcome (ALLOW, WARN, BLOCK, ESCALATE). Fills in rule IDs and redacted snippets.",
    outputs: ["Draft Audit Justification Text", "User-Facing Summary"],
    invariants: ["Deterministic templates guarantee factual accuracy without hallucinations."],
    sampleData: { "draft_text": "Request blocked by mandatory policy POL-MAND-SEC-001 due to detected API credential." }
  },

  "exp-safety": {
    title: "Explanation Safety Check",
    component: "ExplanationAgent",
    type: "Safety Validator Node",
    purpose: "Verifies generated explanation for compliance with privacy invariants.",
    inputs: ["Draft Audit Justification Text"],
    logic: "Scans generated text with regex to guarantee zero raw credentials, passwords, or PII leaked in the explanation.",
    outputs: ["Verified Safe Explanation Text"],
    invariants: ["No raw secrets or unredacted tokens are ever output."],
    sampleData: { "safety_passed": true, "secret_leaks_detected": false }
  },

  "exp-output": {
    title: "Human-Readable Explanation Output",
    component: "ExplanationAgent",
    type: "Agent Output Node",
    purpose: "Emits ExplanationAgentOutput Pydantic schema for audit database and API response.",
    inputs: ["Verified Safe Explanation Text", "Rule Citation List", "User-Facing Summary"],
    logic: "Serializes structured payload containing explanation text, rule citations, and timestamp.",
    outputs: ["ExplanationAgentOutput (Pydantic Schema)", "Audit Log Storage & API Payload"],
    invariants: ["Explains the decision; does not make, influence, or override it."],
    sampleData: {
      "agent": "ExplanationAgent",
      "explanation_text": "Request blocked by mandatory policy POL-MAND-SEC-001 due to detected API credential in outbound payload. Upstream forwarding denied with HTTP 403.",
      "citations": ["POL-MAND-SEC-001"]
    }
  }
};
