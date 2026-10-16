# ARGUS AI — System Architecture Specification

> **Phase**: Established in Phase 3 (Updated whenever architecture or contracts change)  
> **Source of Truth**: [`docs/blueprint.md`](blueprint.md)

---

## 1. Architectural Philosophy and Trust Boundaries
ARGUS AI is an enterprise sensitive-data protection and insider-risk research platform. It enforces deterministic security policies on network traffic through an inline **Proxy Security Gateway** (`mitmproxy`), while delegating deep content and behavioral inspection to an isolated **FastAPI Analysis API** that orchestrates specialized analysis agents.

### Core Trust Boundaries
1. **Client Traffic is Untrusted**: All headers, payloads, query strings, and documents originating from clients are treated as untrusted inputs.
2. **Analysis Service is Local and Authenticated**: The Analysis API binds exclusively to `127.0.0.1` and requires an internal pre-shared secret header (`X-ARGUS-API-Key`) to prevent unauthorized local processes from forging decisions or accessing analysis endpoints.
3. **Transient Content Lifecycle**: The inspectable body payload exists strictly in-memory within the `inspectable_content` field of `NormalizedEvent` during an active analysis call. It is **never** written to persistent logs, error traces, debug representations (`__repr__`), database tables, or dashboard views.
4. **Agents Return Structured Evidence, Never Enforcement**: Analysis agents return schema-validated findings (`Finding`), reason codes, and limitations (`AgentResult`). Agents never execute network actions or make final allow/block decisions.
5. **Deterministic Decision Authority**: The Deterministic Decision Engine has final, exclusive authority over security decisions. Mandatory policy rules cannot be overridden by risk scores, agent opinions, or LLM explanations.
6. **Enforcement is Independently Proven**: A request is proven blocked only when the independent destination simulator receipt log confirms its absence after passing a positive-control reachability check.

---

## 2. Logical Architecture and Staged Pipeline

```text
[Explicitly Configured Test Client]
               |
               v
 [Proxy Security Gateway: mitmproxy] (Phase 10 & 11)
               |
   Assigns Correlation ID (`X-ARGUS-Request-ID`)
   Extracts transient body & sets `inspection_status`
               |
               v
     [Analysis API: FastAPI] (Phase 3 / Integrated Phase 9)
   Authenticated via `X-ARGUS-API-Key`
               |
               v
        [Orchestrator] (Phase 8)
               |
 +-------------+-------------+
 | STAGE 1 (Concurrent)      |
 | - Content Inspection Agent| (Phase 5)
 | - Destination Trust Agent | (Phase 6)
 | - Behavior Risk Agent     | (Phase 15)
 +-------------+-------------+
               |
               v
 +---------------------------+
 | STAGE 2 (Dependent)       |
 | - Policy Evaluation Agent | (Phase 6)
 +---------------------------+
               |
               v
 +---------------------------+
 | STAGE 3 (Dependent)       |
 | - Risk Assessment Agent   | (Phase 7)
 | - Deterministic Engine    | (Phase 8 - Authority)
 +---------------------------+
               |
               v
 +---------------------------+
 | STAGE 4 (Post-Decision)   |
 | - Explanation Agent       | (Phase 7 - Grounds why)
 +---------------------------+
               |
               v
 [Proxy Adapter Enforcement] (Phase 11)
        /              \
       v                v
[Controlled Destination] [Audit Database: PostgreSQL] (Phase 14)
       |                        |
       v                        v
[Independent Receipt Log] [Admin Dashboard] (Phase 17)
```

---

## 3. Immutable Tripartite Status Model
ARGUS AI enforces strict conceptual and schema separation across three orthogonal status dimensions:

### 3.1 `policy_decision`
The deterministic outcome decided by the Deterministic Decision Engine:
- `ALLOW`: Traffic is permitted to proceed upstream.
- `WARN`: Traffic is forwarded with warning metadata/headers or flagged.
- `BLOCK`: Traffic is rejected before upstream transmission; client receives HTTP 403.
- `ESCALATE`: Traffic is held for review or blocked pending administrative authorization.

### 3.2 `inspection_status`
The factual state of request body content visibility:
- `inspected`: Full request body was parsed and inspected by content detectors.
- `metadata_only`: Only connection metadata (SNI, port, IP) was visible (e.g. ordinary HTTPS CONNECT tunnel).
- `unsupported_content_type`: Payload MIME type or binary format is unsupported.
- `unsupported_protocol`: Protocol (e.g., HTTP/3 QUIC) is unsupported.
- `body_too_large`: Payload exceeded `max_request_body_bytes`.
- `extraction_failed`: Document/stream decompression or text extraction failed.
- `not_attempted`: Inspection was skipped by policy (e.g. static safe assets).
- `analysis_unavailable`: **Normative Definition**: The analysis service could not be reached, timed out, or returned an unusable response, meaning inspection never occurred. *(Note: An individual failed agent does NOT cause `analysis_unavailable`; individual agent failures are captured in `AgentResult` and set `analysis_complete=false`)*.

### 3.3 `enforcement_status`
The factual network action executed by the proxy gateway:
- `forwarded`: Request was forwarded to the destination.
- `blocked`: Request was terminated before upstream connect.
- `warning_returned`: Client received a warning response.
- `forwarded_with_warning`: Request was forwarded to upstream AND flagged with `X-ARGUS-Warning`.
- `escalated`: Request was held or rejected pending escalation review.
- `enforcement_failed`: Network error occurred during enforcement.
- `not_applicable`: Enforcement was not required or applicable.

---

## 4. Stable Pydantic Data Contracts

### 4.1 `NormalizedEvent`
Standardized request envelope passed from proxy adapter to Analysis API:
- `event_id`: Unique UUID.
- `correlation_id`: Correlation UUID propagated across proxy logs, API calls, audit records, and destination receipts.
- `schema_version`: Contract schema version (`"1.0"`).
- `timestamp_utc`: Event normalization time.
- `source_type`: Origin tag (`"proxy"`, `"test_client"`).
- `method`, `scheme`, `destination_host`, `destination_port`, `sanitized_path`, `content_type`, `content_length`.
- `inspection_status`: Factual visibility state.
- `extraction_status`: State of document text extraction.
- `pseudonymous_session_id`: Optional allowlisted session ID.
- `content_fingerprint`: Optional SHA256 content fingerprint.
- `metadata`: Allowlisted metadata dictionary.
- **`inspectable_content`**: In-memory transient string (`exclude=True`, `repr=False`).

### 4.2 `Finding`
Discrete sensitive-data match returned by detectors or agents:
- `finding_id`: Unique identifier (e.g. `fnd-abc123`).
- `detector_name`, `category`, `confidence` (0.0 to 1.0), `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- `redacted_evidence`: Masked evidence excerpt (never raw plaintext secret).
- `start_offset`, `end_offset`: Text character bounds.
- `metadata`: Extra details (e.g. match count, pattern ID).

### 4.3 `AgentResult`
Standardized output of each analysis agent:
- `agent_name`: Agent identifier.
- `status`: `completed` | `skipped` | `failed` | `timed_out`.
- `latency_ms`: Execution time in milliseconds.
- `findings`: List of `Finding` models.
- `reason_codes`: Machine-readable justification codes.
- `limitations`: Execution caveats or unsupported elements.
- `error_code`: Sanitized error code if failed.

### 4.4 `AnalysisResponse`
Response returned by Analysis API to proxy gateway:
- `event_id`, `correlation_id`, `schema_version`.
- `policy_decision`: Authoritative decision (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`).
- `risk_score`: Calibrated 0–100 score (nullable if assessment failed).
- `risk_level`: Severity tier.
- `matched_rule_ids`: Matched policy rule identifiers.
- `reason_codes`: Decision justification codes.
- `agent_results`: Individual agent execution results.
- `inspection_status`: Factual inspection status.
- `analysis_complete`: Boolean (false if any agent failed/timed out).
- `explanation`: Auditable evidence-grounded summary.
- `is_placeholder`: Boolean flag (`False` for live Phase 9 pipeline; was `True` in Phase 3 placeholder).

### 4.5 `EnforcementResult`
Record of actual network action executed by proxy adapter:
- `event_id`, `correlation_id`, `policy_decision`, `enforcement_status`, `enforcement_action`, `enforcement_error_code`, `proxy_response_status`, `destination_test_receipt_id`, `enforced_at`.

---

## 5. Concrete Analysis Agents (Phases 5, 6 & 7)

### 5.1 `ContentInspectionAgent` (Phase 5)
- **Execution**: Thread-isolated via `BaseAgent`.
- **Function**: Executes linear-time deterministic detectors on `inspectable_content`.
- **Honesty Invariant**: Non-inspected traffic is marked `AgentStatus.SKIPPED` (never described as clean).
- **Bounds**: Findings count capped (default 50) and execution timeout enforced.

### 5.2 `DestinationTrustAgent` (Phase 6)
- **Execution**: Thread-isolated via `BaseAgent` (Stage 1 concurrent).
- **Function**: Classifies destination host against local configuration into `approved`, `restricted`, `unknown`, `prohibited`.
- **Normalization**: Safely strips schemes, paths, queries, and ports; canonicalizes FQDNs.
- **Lookalike Resistance**: Uses IDNA/Punycode encoding (`uts46=True`) to prevent Unicode homoglyph spoofing.
- **Reputation Invariant**: Unlisted destinations are classified strictly as `unknown` without malicious reputation claims.

### 5.3 `PolicyEvaluationAgent` (Phase 6)
- **Execution**: Thread-isolated via `BaseAgent` (Stage 2 dependent).
- **Dependency**: Evaluates metadata, content findings, destination classification, and authorized session attributes.
- **Rule Matching**: Deterministically matches destination-only, content-only, and combined policy rules.
- **Fail-Visible Invariant**: Malformed or conflicting policy configurations immediately fail with `AgentStatus.FAILED` (`INVALID_POLICY_CONFIGURATION`), never silently disabling controls.
- **Evidence-Only Invariant**: Produces policy match findings and mandatory action recommendations; holds zero network enforcement authority.

### 5.4 `RiskAssessmentAgent` (Phase 7)
- **Execution**: Thread-isolated via `BaseAgent` (Stage 3 dependent).
- **Function**: Aggregates prior findings, destination trust class, and inspection status into an auditable 0–100 score and categorical level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using the deterministic rubric (`docs/risk_rubric.md`, Owner Decision D4).
- **Per-Feature Additivity**: Applies bounded category caps (secrets +60.0 cap, PII +45.0 cap) and destination context weighting (+0.0 to +40.0).
- **Honesty Invariant**: Inspection blindspots add limitations and risk (+10.0 to +25.0) rather than assuming safety.
- **Failure Transparency**: Missing input, deadline expiry, or `ANALYSIS_UNAVAILABLE` yields a `None` score (never a fake `0.0`), with `AgentStatus.FAILED`.
- **Authority Invariant**: Score is advisory only. Score alone **never causes `BLOCK`**; mandatory policy rules remain strictly authoritative even at low risk scores.

### 5.5 `ExplanationAgent` (Phase 7)
- **Execution**: Thread-isolated via `BaseAgent` (Stage 5 post-decision).
- **Function**: Assembles an auditable, human- and machine-readable explanation grounded strictly in the evaluated decision, matched rule IDs, destination classification, inspection status, and risk contributions.
- **Grounding Invariant**: Cites only actual observed rule IDs and signal indicators; cannot invent evidence, fabricate unseen findings, or misrepresent uninspected traffic.
- **Privacy & Redaction**: Plaintext secrets and sensitive content are strictly redacted via safe placeholder replacement.
- **Deterministic Fallback**: If dynamic explanation formatting encounters an internal error, gracefully reverts to a deterministic static fallback template (`EXP-FALLBACK-001`) to maintain fail-safe auditability without crashing.

---

## 6. Pipeline Orchestrator and Deterministic Decision Engine (Phase 8)

### 6.1 Fixed Agent Registry (`AgentRegistry`)
- **Fixed Count (7 Agents)**: Every analysis request processes through the fixed 7-agent pipeline.
- **Explicit Visibility**: Optional agents (`behavior_risk_agent`, `llm_assisted_agent`) are registered as `not_configured` and explicitly return `AgentStatus.SKIPPED` with reason code `AGENT_NOT_CONFIGURED`; they are never silently omitted.
- **Output Bounding**: Enforces `max_agent_findings` (default 50) truncation per agent to guarantee deterministic memory usage.

### 6.2 Staged Execution Lifecycle (`AnalysisOrchestrator`)
1. **Stage 1 (Concurrent)**: `content_inspection_agent` and `destination_trust_agent` execute in parallel worker threads without dependencies.
2. **Stage 2 (Dependent)**: `policy_evaluation_agent` consumes validated findings from Stage 1.
3. **Stage 3 (Dependent)**: `risk_assessment_agent` computes calibrated 0–100 composite risk score and categorical tier from Stages 1 and 2.
4. **Stage 4 (Authoritative)**: `DeterministicDecisionEngine` evaluates the Decision Precedence Table and decides final `policy_decision`.
5. **Stage 5 (Post-Decision)**: `explanation_agent` executes after the decision, grounding its explanation in the final outcome and matched rules.

### 6.3 Deterministic Decision Engine (`DeterministicDecisionEngine`)
- **Exclusive Authority**: Sole final authority for `ALLOW`, `WARN`, `BLOCK`, `ESCALATE`.
- **Strict Precedence Rows (1 to 7)**: Evaluates Rows 1 to 7 monotonically (`BLOCK` > `ESCALATE` > `WARN` > `ALLOW`). Later rows may only make the outcome stricter, never more lenient.
- **Supremacy Invariants**: Mandatory `BLOCK` rules (Row 2) unconditionally override low risk scores, benign findings, and downstream agent failures.

---

## 7. Proxy Gateway Adapter (Phase 10 & 11)

### 7.1 Proxy Adapter Lifecycle (`ArgusProxyAdapter`)
- **Integration**: Plugs directly into `mitmproxy` via native async lifecycle hooks (`request`, `response`, `error`, `running`, `done`).
- **Bound Locally**: Binds exclusively to localhost (`127.0.0.1`), configured strictly for explicit local test clients and controlled destinations.
- **Scope Restriction**: Enforces `is_in_scope()` filtering to prevent intercepting unrelated machine traffic.
- **Correlation Preservation**: Preserves client-supplied `X-ARGUS-Request-ID` unchanged (does not add duplicate headers). Generates fallback correlation ID when absent.
- **Safe Forwarding**: Forwards supported safe requests to destination simulator and verifies transit via proxy seen IDs and independent destination receipts.
- **Upstream Error Handling**: Traps connection failures and returns HTTP 502 Bad Gateway with correlated error logging.
- **Bypass Detection Standard**: Forwarding proof requires presence in both independent destination receipts AND proxy gateway correlation logs.

---

## 8. Proxy Network Enforcement and Failure Policy (Phase 11)

### 8.1 Request Normalization and Hygiene (`normalizer.py`)
- **Allowlisted Fields**: Normalizes method (uppercase), scheme (lowercase), host, port, sanitized path, content type, content length.
- **URL Path Sanitization**: Strips sensitive query strings and query parameter values from URL paths (`sanitized_path`) to prevent credential leakage in logs and models.
- **Pseudonymous Session ID**: Extracted strictly from the single agreed header `X-ARGUS-Session-ID` (Owner Decision D6). Absent header normalizes to `None` ("no session").
- **Hard Body-Size Cap**: Enforces `max_request_body_bytes` (default 1 MB). Payloads exceeding the cap are marked `InspectionStatus.BODY_TOO_LARGE` without buffering or text decoding.
- **Metadata Sanitization**: Strictly excludes sensitive authentication headers (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-ARGUS-API-Key`) from event metadata.

### 8.2 Async Analysis Client Communication
- **Async Client**: Utilizes `httpx.AsyncClient` inside the asynchronous `request()` hook.
- **Shared-Secret Authentication**: Calls `/api/v1/analyze` passing the pre-shared secret header `X-ARGUS-API-Key`.
- **Strict Timeouts**: Configured with `analysis_timeout_seconds` (default 5.0s) to bound proxy latency.

### 8.3 Concrete Network Enforcement (Owner Decision D5)
- **ALLOW**: Forwards request upstream without modification. Enforcement status: `forwarded`.
- **BLOCK**: Halts flow before upstream connection; returns HTTP 403 Forbidden with structured refusal details (`detail`, `rule_ids`, `reason_codes`, `correlation_id`). Enforcement status: `blocked`.
- **WARN**: Forwards request upstream with warning (`forwarded_with_warning`). Injects `X-ARGUS-Warning` header into upstream request and downstream client response; flags in metadata.
- **ESCALATE**: Halts flow before upstream connection; returns HTTP 403 Forbidden with `"held for administrative review"`. Enforcement status: `escalated`.

### 8.4 Configurable Failure Policy (Owner Decision D3)
When analysis is unavailable (outages, timeouts, schema mismatch, auth failure):
- **`fail_closed` (Default)**: Refuses ALL in-scope requests before upstream forwarding; returns HTTP 503 Service Unavailable. Invariant: Invalid analysis responses never silently become ALLOW.
- **`fail_open`**: Forwards in-scope requests upstream to preserve availability.
- **Audit Flagging**: Marks `is_failure_policy: true` and logs descriptive error codes (e.g. `ANALYSIS_SERVICE_OUTAGE`, `ANALYSIS_SERVICE_TIMEOUT`, `ANALYSIS_AUTH_FAILURE`, `ANALYSIS_SCHEMA_MISMATCH`).

### 8.5 Append-Only JSONL Enforcement Logger (`EnforcementLogger`)
- Writes immutable operational audit entries to `data/enforcement.jsonl` prior to the introduction of the PostgreSQL database in Phase 14.
- Every entry contains the unique request correlation ID, separate `policy_decision` and `enforcement_status` fields, action description, response status, failure policy flags, and rule IDs.
- Transient-content privacy guarantee: Raw inspectable content and sensitive headers are strictly excluded.

---

## 9. Audit Database and Event Query API (Phase 14)

### 9.1 Relational Audit Data Model (`src/argus_ai/db/models.py`)
- **Seven Tables (per Blueprint)**:
  1. `events`: Root event metadata, method, host, port, path, status codes, and tripartite `inspection_status`.
  2. `agent_runs`: Per-agent execution metadata, status (`SUCCESS`, `SKIPPED`, `FAILED`), execution latency (ms), and reason codes.
  3. `findings`: Schema-validated findings with category, rule ID, detector, confidence, and sanitized masked evidence (zero raw content).
  4. `policy_decisions`: Authoritative decision (`policy_decision`), composite risk score (0–100), risk tier, grounding explanation, matched rule IDs.
  5. `enforcement_results`: Final proxy gateway action (`enforcement_status`), action description, failure policy flags.
  6. `policy_versions`: Immutable policy version tracking, description, and active status.
  7. `destination_categories`: Host-to-category lookup and destination trust classification.
- **Strict UTC Timestamps**: All timestamps stored with UTC timezone semantics (`timestamp_utc`).
- **Explicit High-Performance Indexes**: Indexes created on `event_id`, `correlation_id`, `timestamp_utc`, `policy_decision`, and `enforcement_status` for sub-second audit queries.
- **Tripartite Status Separation**: `policy_decision`, `inspection_status`, and `enforcement_status` reside in separate, dedicated columns across `events`, `policy_decisions`, and `enforcement_results`.
- **Zero Raw Content Invariant**: Payloads, raw text, and sensitive credentials (`Authorization`, `Cookie`, `X-ARGUS-API-Key`, `X-ARGUS-Admin-Key`) are strictly excluded from all tables and database mappings.

### 9.2 Migrations and Storage Isolation
- **SQLAlchemy 2.x**: Declarative models using 2.0 `Mapped` and `mapped_column` type annotations.
- **Repeatable Alembic Migrations**: Version-controlled migrations in `migrations/versions/` support full lifecycle (`upgrade head`, `downgrade -1`, `upgrade head`).
- **PostgreSQL 16 via Docker Compose**: Standalone PostgreSQL 16 container defined in `docker-compose.yml` bound to port 5432 with health check probe.
- **Test Mode Portability**: In test environments (`ARGUS_ENVIRONMENT=test`), defaults to zero-dependency SQLite database (`sqlite:///./data/test_audit.db`) with foreign key enforcement pragmas, enabling fast, isolated test execution without Docker dependencies.

### 9.3 Audit Service and Write Failure Policy (Owner Decisions D7 & D8)
- **Visible Failure with Emergency Fallback (D8)**: Audit database write failures are logged as critical errors, tracked in application state (`last_audit_write_failed=True`), and immediately appended to an emergency local fallback log (`data/emergency_audit_fallback.jsonl`). Failures are never silently swallowed.
- **Retention & Safe Test Reset (D7)**:
  - Controlled database reset endpoint (`POST /api/v1/admin/reset`) enabled exclusively when `ARGUS_ENVIRONMENT=test`.
  - Retention purge utility (`purge_expired_records(days=30)`) purges records older than the retention threshold with cascading foreign key deletes.
- **Legacy Log Import**: Seamlessly migrates Phase 11 JSONL records into PostgreSQL tables without loss of correlation IDs or evidence consistency.

### 9.4 Event Query API and Administrative Security (Owner Decision D9)
- **Dedicated Admin Authentication (D9)**: Administrative and query endpoints require the dedicated `X-ARGUS-Admin-Key` header (`ARGUS_ADMIN_KEY`), separated from the proxy internal API key (`X-ARGUS-API-Key`).
- **SQL Injection Defense**: Queries use parameterized SQLAlchemy statements with strict sorting allowlists (`timestamp_utc`, `event_id`, `correlation_id`, `policy_decision`, `enforcement_status`).
- **Pagination & Bounded Responses**: Default limit 50, maximum cap 200 items per page with total count calculation.
- **Endpoints**:
  - `GET /api/v1/events`: Paginated search with filtering by decision, inspection status, enforcement status, destination host, and date range.
  - `GET /api/v1/events/{event_id}`: Full event inspection with linked agent runs, findings, decision record, and enforcement result.
  - `POST /api/v1/admin/reset`: Test-mode data reset.
  - `POST /api/v1/admin/purge`: Retention policy execution.
  - `POST /api/v1/admin/import-enforcement-log`: Phase 11 JSONL migration utility.

---

## 10. Behavior and Insider-Risk Agent (Phase 15)

### 10.1 Stateful Session Baselines
- Extends the Stage 1 pipeline with stateful behavioral anomaly detection (`BehaviorRiskAgent`).
- Derives rolling session baselines: request velocity (req/min), cumulative egress volume (bytes/min), sensitive category transition rate, and high-frequency repeated access.
- Invariants: Uses pseudonymous session IDs (`X-ARGUS-Session-ID`) or masked client identifiers; does not track persistent PII across tenant domains.

### 10.2 Risk Rubric Integration
- Emits structured findings (`Finding`) calibrated to the project risk rubric (`docs/risk_rubric.md`).
- Severity mappings: `LOW` (slight velocity spike), `MEDIUM` (sudden sensitive category jump), `HIGH` (rapid succession of bulk document requests).
- Feeds findings into the Risk Assessment Agent (Stage 3) without directly commanding enforcement.

---

## 11. Supplemental LLM Provider Integration (Phase 16)

### 11.1 Vendor-Independent Provider Interface
- Abstract interface `BaseLLMProvider` decoupling model providers (OpenAI, Anthropic, Mock) from analysis logic.
- Disabled by default when credentials are absent; requires explicit opt-in (`ARGUS_LLM_ENABLED=true`).

### 11.2 Safety Invariants and Untrusted Model Model
- Minimum necessary redacted input only; raw payloads and client secrets are never passed to external LLM prompts.
- Rigid prompt templates strictly separating instructions from untrusted content tokens to resist prompt-injection attacks.
- Model responses treated as untrusted data: validated against strict Pydantic JSON schemas; malformed, hallucinated, or oversized outputs are discarded with explicit error reason codes.
- Deterministic Decision Engine has final exclusive authority; LLM output serves only as supplemental classification signal and human-readable paraphrase.

---

## 12. Administrator Dashboard Architecture (Phase 17)

### 12.1 Modern SPA Design
- Built with React 19, TypeScript, Vite, and Tailwind CSS.
- Communicates exclusively with the authenticated Event Query API (`X-ARGUS-Admin-Key`).
- Secret safety: Zero API keys, private certs, or credentials embedded in frontend bundle.

### 12.2 Observability and Redaction Invariant
- Visual distinction between authoritative `policy_decision` and observed `enforcement_status`.
- Complete visibility into agent execution states (`COMPLETED`, `FAILED`, `TIMED_OUT`, `SKIPPED`).
- Client-side redaction guarantee: displays only masked findings and metadata; raw payloads are strictly excluded from state and DOM.

---

## 13. Policy Management, Versioning, and Audit Safety (Phase 18)

### 13.1 Declarative Policy Engine
- Versioned declarative YAML/JSON policy configurations (`PolicyConfig`).
- Strictly rejects unknown operators, arbitrary expressions, or code evaluation.
- Prevents self-lockout: mandatory safeguards cannot be deactivated or deleted.

### 13.2 Server-Side Authorization and Immutable Auditing
- Mutation endpoints protected by administrative authentication (D9).
- Every activation/deactivation generates an immutable audit record (`actor`, `timestamp_utc`, `before_version`, `after_version`, `change_reason`).
- Policy version recorded on every single analysis decision for complete historical reproducibility.

---

## 14. Authorized TLS-Inspection Feasibility Lab (Phase 19)

### 14.1 Feasibility Scope and Privacy Invariants
- Feasibility testing limited strictly to project-owned test clients, project-owned test CA (`argus-test-ca.crt`), and controlled destination simulator.
- Non-covert guarantee: Client trust requires explicit installation; private keys never enter Git.
- Ordinary HTTPS CONNECT tunnels expose only metadata (`metadata_only`); body inspection is asserted only when decryptability is verified.

### 14.2 Resilient Teardown and Failure Handling
- Handles untrusted client certificates, upstream TLS handshake errors, and explicit CA removal.
- Clean teardown utilities ensure temporary trust anchors are completely removed after test completion.

---

## 15. Evaluation Benchmark Engine and Project Freeze (Phase 20)

### 15.1 Empirical Measurement Framework (`src/argus_ai/evaluation/`)
- Dataset (`dataset.py`): 39 labelled test cases across canonical, held-out, clean benign, near-miss, and 4 adversarial variant topologies.
- Runner (`runner.py`): Measures real precision, recall, F1, FPR, FNR, latency percentiles, proxy overhead, receipt proofs, tripartite coverage, and agent reliability.
- Metrics (`metrics.py`): Validated schema container serializing empirical results to `data/evaluation/latest_evaluation_report.json`.

### 15.2 Project Freeze and Hardening Criteria
- All 27 Definition-of-Done criteria in `docs/blueprint.md` Section 16 empirically verified.
- 100% test pass rate across unit, integration, and security suites (396 passed).
- Zero fabrication guarantee: All metrics derive directly from recorded execution outputs.

