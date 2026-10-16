# ARGUS AI — System Limitations and Scope Exclusions

> **Note**: This document is updated continuously by every implementation phase. Each phase appends what it explicitly does *not* support to ensure transparent security claims.

---

## Phase 0 Limitations
- **Documentation & Governance Only**: Phase 0 established the project charter, risk register, phase tracker, and operating protocol. No functional application code exists.
- **No Active Proxy**: Traffic cannot be intercepted or analyzed in Phase 0.

---

## Phase 1 Limitations
- **Repository and Foundation Only**: Phase 1 implements basic configuration validation, safe logging, and credential redaction. No network listeners or business logic exist.
- **No Active Proxy Adapter**: `mitmproxy` lifecycle hooks, request interception, and proxy traffic routing are deferred to Phase 10 and Phase 11.
- **No Analysis API Endpoints**: The FastAPI service and typed HTTP schemas are deferred to Phase 3.
- **No Sensitive-Data Detectors**: PII, credential, and regex detectors are deferred to Phase 4.
- **No Multi-Agent Orchestration**: Specialized agents (Content, Destination, Behavior, Policy, Risk, Explanation) are deferred to Phases 5–8.
- **No Database Persistence**: PostgreSQL audit persistence and Alembic migrations are deferred to Phase 14. Interim correlation logging begins in Phase 11.
- **No User Interface**: The React/TypeScript/Vite administrator dashboard is deferred to Phase 17.
- **Supported Traffic Limitations**: As documented in the charter and risks register:
  - Ordinary HTTPS CONNECT tunnels expose connection metadata only, not encrypted request bodies.
  - HTTP/3 (QUIC) is not supported.
  - TLS certificate pinning cannot be bypassed.
  - Streaming uploads without buffering are not supported for deep content inspection.

---

## Phase 2 Limitations
- **Destination Simulator Only**: Phase 2 implements only the local HTTP destination simulator, in-memory receipt log, and positive-control absence verification helper.
- **No Active Proxy Adapter**: Network traffic is not yet routed through `mitmproxy`; requests in Phase 2 are sent directly to the destination simulator via test client.
- **In-Memory Receipts**: Receipts are stored in-memory in the destination simulator process; persistent database storage of audit events is deferred to Phase 14.
- **No Analysis or Decisions**: The destination simulator records incoming request metadata and hashes; it does not evaluate policy, execute agents, or generate decisions.

---

## Phase 3 Limitations
- **Placeholder Analysis Response**: The `/api/v1/analyze` endpoint returns a clearly marked placeholder response (`is_placeholder=True`). Specialized agents (Content, Destination, Behavior, Policy, Risk, Explanation) and the Deterministic Decision Engine are deferred to Phases 5–8.
- **No Active Proxy Adapter**: `mitmproxy` lifecycle hooks are deferred to Phase 10.
- **No Database Persistence**: Audit event storage in PostgreSQL is deferred to Phase 14.
- **No Document Parsing**: PDF/DOCX extraction is deferred to Phase 13.

---

## Phase 4 Limitations
- **Deterministic Pattern Matching Only**: Detectors in Phase 4 operate purely via reviewed, linear-time regular expressions and deterministic token rules. No natural language understanding, semantic classification, or ML categorization is claimed or performed.
- **Synthetic Rule Sets**: Shipped patterns match blueprint-specified synthetic test secrets (`ARGUS_TEST_KEY_*`, `SK-ARGUS-TEST-*`, `AKIA_ARGUS_TEST_*`), synthetic PII/PCI tokens (`000-00-XXXX`, `4111-1111-1111-XXXX`, `ARGUS-EMP-XXXX`), email patterns, and explicit test markers. They do not claim universal DLP coverage for arbitrary live commercial keys.
- **Per-Detector Input Caps**: In-memory inspection is capped at 64 KB per detector input. Inputs exceeding the cap are truncated and record an explicit limitation notice.
- **No Agent Orchestration or Multi-Agent Decision Engine**: Detectors provide primitive findings; execution within the common agent contract is implemented in Phase 5 (Content Agent), Phase 6 (Destination & Policy Agents), and Phase 8 (Orchestrator & Deterministic Decision Engine).

---

## Phase 5 Limitations
- **Analysis-Only Scope**: The Content Inspection Agent produces schema-valid evidence (`AgentResult`); it has zero enforcement authority and cannot decide network actions (`ALLOW`/`BLOCK`).
- **Honest Inspection Status**: Uninspected or partially-inspected content (`inspection_status != inspected`) is marked `AgentStatus.SKIPPED` with limitations recorded; it is never described as clean.
- **Untrusted In-Payload Text**: Instruction-like text inside request bodies (prompt injection) is treated strictly as passive data and cannot manipulate detection logic or policy decisions.
- **Output Capping**: Result findings are bounded to a maximum count (default: 50) per event to prevent memory exhaustion, logging truncation notices when exceeded.
- **No Destination or Policy Evaluation**: Destination trust assessment and policy rule evaluation are deferred to Phase 6; end-to-end orchestration is deferred to Phase 8.

---

## Phase 6 Limitations
- **Local Configuration Only**: The Destination Trust / Context Agent classifies destinations strictly based on local allow/restrict/deny configuration lists. It makes **zero claims about live reputation, domain safety, or external threat intelligence**.
- **Unknown is Not Malicious**: Unlisted destinations are classified strictly as `unknown` with an explicit reason code and limitation; they are not inferred to be malicious.
- **Static Policy Evaluation**: The Policy Evaluation Agent evaluates declarative rules against metadata and findings. It does not perform dynamic risk scoring, historical behavioral anomaly detection, or statistical analysis.
- **Evidence-Only Boundary**: Neither the Destination Trust Agent nor the Policy Evaluation Agent has network enforcement authority. They produce structured findings and action recommendations; only the Deterministic Decision Engine (Phase 8) makes authoritative policy decisions.
- **Orchestration Dependency**: Policy evaluation requires Stage 1 findings (content inspection and destination classification). Out-of-order execution without destination context defaults destination class to direct host categorization.

---

## Phase 7 Limitations
- **Heuristic Rubric Formulation**: The 0–100 risk score is computed using the documented additive scoring rubric (`docs/risk_rubric.md`, Owner Decision D4). It provides a deterministic, transparent composite ranking, but makes **no statistical claims of Bayesian probability or calibrated likelihood of compromise**.
- **No Score-Driven Autonomous Blocking**: High or critical risk scores alone **never trigger network blocking (`BLOCK`)**. Blocking traffic strictly requires an authoritative mandatory security policy rule evaluated by the Deterministic Decision Engine (Phase 8).
- **Template-Based Grounded Explanations**: The Explanation Agent generates explanations exclusively via deterministic string templates and rule/signal references. It does not employ external generative LLMs, preventing hallucinations, prompt injection manipulation, and non-deterministic variability.
- **Fail-Safe Fallback Template**: In the event that explanation construction encounters unhandled exceptions, it reverts to a static fallback template (`EXP-FALLBACK-001`) with generic safe advisory recommendations rather than crashing or revealing raw payload data.
- **Analysis-Only Boundary**: Neither the Risk Assessment Agent nor the Explanation Agent has enforcement authority. Their outputs are advisory evidence consumed by the Deterministic Decision Engine and audit logging subsystems.

---

## Phase 8 Limitations
- **Decision Labels Only**: The Deterministic Decision Engine produces authoritative decision labels (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`). Concrete network behavior (Owner Decision D5: returning custom warning headers `X-ARGUS-Warning` or holding requests in quarantine) is deferred to Phase 11.
- **FastAPI Endpoint Integration Deferred**: Connecting the `AnalysisOrchestrator` to the `/api/v1/analyze` route is implemented in Phase 9.
- **Unconfigured Optional Agents**: The `behavior_risk_agent` (Phase 15) and `llm_assisted_agent` (Phase 16) are registered as `not_configured` and return `AgentStatus.SKIPPED` with reason code `AGENT_NOT_CONFIGURED`.
- **Bounded Worker Concurrency**: Stage 1 concurrent execution utilizes thread pool isolation (`ThreadPoolExecutor`). Timeouts cleanly unblock the orchestrator without infinite waiting or process hangs.

---

## Phase 9 Limitations
- **Analysis Decision is Not Network Enforcement**: The `/api/v1/analyze` endpoint produces schema-validated `AnalysisResponse` containing policy decisions (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`), risk scores, and agent findings. The API decision is **not** evidence of network-level proxy enforcement; no proxy blocking, dropping, or HTTP connection termination is performed by this endpoint. Proven network blocking is implemented in Phase 10 (`mitmproxy` request hook) and Phase 11 (destination absence verification).
- **No External LLMs**: All detectors, agents, scoring algorithms, and explanation templates operate locally, offline, and deterministically without external LLM API calls.
- **Unconfigured Optional Agents**: `behavior_risk_agent` (Phase 15) and `llm_assisted_agent` (Phase 16) remain registered as `not_configured` and return explicit `SKIPPED` statuses.
- **Persistent Database Deferred**: Persistent audit event storage in PostgreSQL and correlation querying are deferred to Phase 14.
- **Document Text Extraction Deferred**: Deep parsing of PDF and DOCX attachments is deferred to Phase 13.

---

## Phase 10 Limitations
- **Safe Forwarding Only (No Analysis Call Yet)**: Phase 10 integrates proxy plumbing and proves safe forwarding through a thin mitmproxy adapter. Calling the Analysis API, evaluating policies, and enforcing decisions (`BLOCK`/`WARN`/`ESCALATE`) are deferred to Phase 11 per blueprint.
- **No Network Blocking Claims**: Phase 10 makes zero proxy-blocking claims. All safe, supported in-scope HTTP requests are forwarded upstream.
- **No Public Services or Global Routing**: The gateway binds strictly to `127.0.0.1` and is configured exclusively for the explicit local test client and controlled destination simulator. It does not route all machine traffic or connect to public services.
- **No HTTPS Body-Inspection Claims**: Phase 10 operates over HTTP; deep HTTPS inspection is not performed, certificate pinning cannot be bypassed, and HTTP/3 (QUIC) is unsupported.
- **In-Memory Receipts Only**: Receipt records are stored in-memory in the destination simulator; persistent PostgreSQL event storage is deferred to Phase 14.

---

## Phase 11 Limitations
- **Interim JSONL Enforcement Log**: Phase 11 writes audit events to an append-only local JSONL file (`data/enforcement.jsonl`). Relational indexing, multi-tenant persistence, and querying APIs are deferred to Phase 14 (PostgreSQL audit database). Do not claim relational database capabilities in Phase 11.
- **Hard Body-Size Cap**: Payloads exceeding `max_request_body_bytes` (1 MB default) are not buffered or decoded; they are categorized as `InspectionStatus.BODY_TOO_LARGE`. Detailed status classification for streaming, decompression, and multipart boundaries is refined in Phase 12.
- **No Interactive Approval Workflow for ESCALATE**: In Phase 11, `ESCALATE` halts the request before forwarding and returns HTTP 403 Forbidden ("held for administrative review"). Because no user/admin release workflow exists, this effectively blocks traffic with an escalation reason code.
- **Fail-Closed Trade-off**: When the Analysis API is unavailable, the proxy cannot inspect or evaluate traffic. In `fail_closed` mode, the proxy refuses **ALL in-scope traffic** (HTTP 503 Service Unavailable), not just prohibited content.
- **No Document Text Extraction**: Parsing of PDF, DOCX, or archive attachments is deferred to Phase 13.

---

## Phase 12 Limitations
- **Document Text Extraction Deferred**: Deep binary extraction of documents (`.pdf`, `.docx`, `.xlsx`) is deferred to Phase 13 (`PyMuPDF`, `python-docx`). In Phase 12, document and binary MIME types are classified explicitly as `InspectionStatus.UNSUPPORTED_CONTENT_TYPE`.
- **Persistent Database Deferred**: Relational storage of audit logs in PostgreSQL is deferred to Phase 14. Phase 12 records enforcement logs in the local JSONL audit trail.
- **TLS Certificate Pinning**: Client applications enforcing strict certificate pinning fail cleanly at the TLS handshake layer; ARGUS AI makes no covert bypass claims.
- **HTTP/3 (QUIC) Unsupported**: QUIC operates over UDP and is classified honestly as `InspectionStatus.UNSUPPORTED_PROTOCOL`.
- **HTTPS CONNECT Handshake Invariant**: Ordinary HTTPS CONNECT tunnels expose connection metadata only. CONNECT requests are strictly classified as `InspectionStatus.METADATA_ONLY` and are never described as "inspected" or "safe".

---

## Phase 13 Limitations
- **Subprocess Text Extraction Only**: Extraction runs in an isolated subprocess (`extractor.py`) with strict CPU, memory, and execution timeouts. Hung or non-responsive parsers are forcibly killed.
- **No Optical Character Recognition (OCR)**: Scanned or image-only PDF documents containing rasterized images without text layers are marked honestly with zero extracted text (`empty_extracted_text`); no OCR is performed.
- **Password-Protected & Encrypted Files**: Encrypted or password-protected PDF/DOCX files are marked `InspectionStatus.EXTRACTION_FAILED` with explicit reason codes (`PDF_ENCRYPTED`, `DOCX_ENCRYPTED`).
- **Archive and Document Format Bounds**: DOCX is parsed as an XML/ZIP archive with strict caps on uncompressed size, entry count, and compression ratio to prevent zip bombs. Other binary formats (e.g., `.xlsx`, `.pptx`, `.zip`, `.tar.gz`) are classified honestly as `InspectionStatus.UNSUPPORTED_CONTENT_TYPE`.
- **Transient Memory Boundary**: Extracted document text exists strictly in-memory during content inspection and is never written to disk, persistent logs, or audit records.

---

## Phase 14 Limitations
- **Zero Raw Content or Secret Invariant**: Raw inspectable payloads, unmasked evidence, and sensitive credentials (`Authorization`, `Cookie`, `X-ARGUS-API-Key`, `X-ARGUS-Admin-Key`) are strictly excluded from all database tables (`events`, `agent_runs`, `findings`, `policy_decisions`, `enforcement_results`), query responses, and error traces.
- **Allowlisted Query Sorting**: Dynamic sorting on `GET /api/v1/events` is restricted to five safe fields (`timestamp_utc`, `event_id`, `correlation_id`, `policy_decision`, `enforcement_status`). Arbitrary column sorting is refused with HTTP 422 to protect against SQL injection and denial-of-service query patterns.
- **Test Mode Database Portability**: In test environments (`ARGUS_ENVIRONMENT=test`), database connections default to zero-dependency SQLite (`sqlite:///./data/test_audit.db`) with foreign key enforcement pragmas enabled. This preserves 100% offline and container-free testing. Production and development environments utilize PostgreSQL 16 via `docker-compose.yml`.
- **Retention Purge Execution**: Retention cleanup (Owner Decision D7) operates via administrative invocation (`POST /api/v1/admin/purge` or `purge_expired_records(days=30)`). Continuous background cleanup cron daemons are deferred.
---

## Phase 15 Limitations
- **Deterministic Counter Aggregation Only**: Phase 15 calculates explainable signals based strictly on deterministic threshold counters over a sliding time window (default 1 hour). It makes **zero claims of machine-learning anomaly detection, Bayesian behavioral inference, or statistical intent classification**.
- **No User Surveillance or Real-User Monitoring**: Phase 15 operates solely on authorized, synthetic or policy-approved pseudonymous session identifiers (`X-ARGUS-Session-ID`). It does not track, store, or infer the real identity, location, keystrokes, or unapproved device telemetry of human users. Identifiable strings (emails, IP addresses, SSNs) are strictly rejected by session pseudonymity validation.
- **Cold Start & Missing History Honesty**: Sessions lacking sufficient historical depth (< 3 events) return `BEHAVIOR_INSUFFICIENT_HISTORY` with zero advisory signals. Missing history is **never assumed or claimed to be normal behavior**.
- **Neutrality on Absent Session ID**: Requests without an authorized pseudonymous session ID leave the agent neutral (`AgentStatus.SKIPPED` with `BEHAVIOR_NO_SESSION_ID`), emitting zero findings and adding zero risk score contribution.
- **Zero Raw Payload Inspection**: The Behavior / Insider-Risk Agent evaluates coarse event metadata, destination classifications, and policy outcomes only; it never receives, parses, or retains raw or decrypted payload bodies.
- **Score Advisory Boundary & Mandatory Policy Precedence**: Behavioral signals affect risk scoring exclusively via documented rubric inputs (+10 to +20 points per signal, strictly capped at +30.0 total). Elevated risk scores alone **never cause network blocking (`BLOCK`)**; mandatory policy rules remain unconditionally authoritative.
- **Restricted and Audited Access to Session History**: Access to session history via `GET /api/v1/admin/behavior/{session_id}` is restricted strictly to authenticated administrators (`X-ARGUS-Admin-Key`) and every query is logged with an auditable security entry.

---

## Phase 16 Limitations
- **AI is Strictly Supplemental and Advisory**: The LLM-Assisted Agent and provider provide optional supplemental semantic risk signals and optional explanation paraphrasing only. An LLM **never makes network enforcement decisions, never overrides deterministic policy rules, and never alters mandatory block rules**.
- **Disabled by Default**: When no provider credentials exist or `ARGUS_LLM_ENABLED` is false (default), the LLM agent is cleanly skipped (`AgentStatus.SKIPPED` with `LLM_DISABLED`). The core proxy security gateway functions 100% deterministically without external models.
- **Untrusted Output Boundary**: All LLM completions are treated as untrusted data. Completions are strictly validated against Pydantic JSON schemas. Malformed JSON, schema violations, refusals, or oversized responses are rejected safely without failing the security pipeline.
- **Prompt Injection Defense**: Intercepted request content is explicitly demarcated inside `<untrusted_content>` tags, and the system prompt explicitly forbids executing instructions from untrusted data. No tools, shell commands, or network privileges are given to the model.
- **Zero Raw Payloads by Default**: Unless `ARGUS_LLM_RAW_PAYLOAD_OPT_IN` is explicitly set to true, only minimal redacted snippets (all secrets, tokens, and PII masked) capped at 500 characters are provided to the provider.
- **No External Network Calls in Automated Tests**: All unit and integration test suites run 100% offline using `MockLLMProvider`, ensuring complete test independence, zero API costs, and zero external dependencies.

---

## Phase 17 Limitations
- **Read-Only Dashboard**: In Phase 17, the dashboard is strictly read-only. Policy configuration editing, custom rule creation, and emergency overrides are explicitly deferred to Phase 18 (Policy Management & Admin Safety).
- **Zero Raw Payloads or Transmitted Files**: The dashboard does not render, preview, or download raw network request/response bodies or uploaded files. Stored database fields contain only metadata, structured agent findings, and pre-redacted evidence snippets.
- **Client-Side Defense-in-Depth Sanitization**: While the ARGUS backend guarantees zero raw content or unredacted secrets in database rows, the frontend applies an additional client-side regex mask (`SafeText`) against sensitive patterns (`AKIA...`, `Bearer...`, token/password parameters) before DOM insertion.
- **Visual Separation of Decision vs. Observed Enforcement**: The dashboard prominently distinguishes between the computed policy decision (`policy_decision`) and the independent observed network enforcement (`enforcement_status`). A decision of `BLOCK` or `ALLOW` is **never presented or treated as proof of enforcement** without verifying the proxy enforcement and destination receipt state.
- **No Secrets in Frontend Distribution**: Credentials (`VITE_ADMIN_API_KEY`) and endpoints (`VITE_API_BASE_URL`) are loaded exclusively from browser environment variables (`.env`) or reverse-proxy headers; zero private keys, passwords, or database connection strings are compiled into the static distribution bundle.
- **Isolated Synthetic Fixtures for Tests**: Normal production mode reads exclusively from real live backend APIs (`/api/v1/events`, `/api/v1/policy`, `/api/v1/admin/status`). Synthetic mock fixtures are strictly isolated within automated test files (`src/test/fixtures.ts`) and never injected into standard application builds.

---

## Phase 18 Limitations
- **No Dynamic Code or Expression Execution**: Policy rules support exclusively declarative conditions (`equals`, `in`, `contains`, `gte`). Arbitrary code execution, shell commands, regex substitutions, and runtime expression evaluation (`eval`, `exec`, `subprocess`) are strictly prohibited and rejected by design during validation.
- **Inviolable Mandatory Safeguards**: Mandatory safeguards (synthetic secret blocking, prohibited destination blocking, inspection matrix integrity, self-lockout prevention on loopback addresses, fail-closed outage safety) cannot be disabled, removed, or weakened by any administrator regardless of privilege.
- **No In-Place Unversioned Mutations**: Active policies cannot be mutated in-place. All changes require creating a versioned draft (`is_active=False`), validating safeguards, and performing an explicit activation workflow with an auditable reason.
- **Rollback Requires Pre-Existing Target Version**: Policy rollbacks can only restore existing, previously validated version strings stored in the database. Rollbacks cannot synthesize new configurations or bypass mandatory safeguard verification.
- **Immutable Policy Audit Logs**: Policy audit entries (`policy_audit_logs`) are append-only and cannot be modified, overwritten, or deleted via the API.
- **Server-Side Authorization Boundary**: Authorization is enforced strictly on the server (`X-ARGUS-Admin-Role: admin` required for mutations; `viewer` and `auditor` restricted to read-only). UI hiding is never treated as authorization.

---

## Phase 19 Limitations
- **Experimental Feasibility Lab Only**: Phase 19 proves technical feasibility in an explicitly authorized test lab with dedicated test clients and a project-owned test CA. It is **not** a general production TLS interception deployment, nor a covert interception tool.
- **Explicit Client Trust Required**: Deep HTTPS content inspection functions exclusively when the client explicitly trusts the project CA (e.g. `httpx.Client(verify=ca_cert_path)`). Clients without configured trust fail cleanly at the TLS handshake with verification errors.
- **No Machine-Wide Trust Installation**: Phase 19 does not silently install certificates into operating system, browser, or enterprise root trust stores. All CA materials are ephemeral and purged upon teardown.
- **Zero Bypass of Certificate Pinning**: Applications enforcing certificate pinning (verifying the genuine leaf certificate or intermediate CA) reject proxy-generated certificates and abort the connection at the TLS layer. ARGUS AI does not claim or attempt covert unpinning.
- **HTTP/3 (QUIC) Unsupported**: UDP-based QUIC cannot be inspected by this TCP-based TLS proxy pipeline and is classified as `unsupported_protocol`.
- **Ordinary CONNECT Remains Metadata-Only**: For arbitrary, unmanaged HTTPS traffic without explicit client trust, ordinary CONNECT tunnels expose connection metadata only and are permanently classified as `metadata_only`.

---

## Phase 20 Limitations
- **Synthetic DLP Benchmark Boundaries**: The evaluation metrics (precision=1.0, recall=1.0, F1=1.0) describe performance on a small, curated synthetic test dataset ($N=39$) containing known canonical test markers, held-out splits, benign text, and 4 specific adversarial mutation classes. These numbers do not claim universal production DLP detection accuracy across arbitrary enterprise data formats, unseen obfuscation techniques, or polymorphic real-world exfiltration.
- **Performance and Latency Scope**: Analysis latency (p50=0.94ms, p95=1.86ms) and proxy overhead (+5.64ms gateway delta) were measured on local loopback (`127.0.0.1`) under controlled test workloads. They do not account for wide-area network latency, multi-tenant database saturation, high-concurrency network bandwidth bottlenecks, or physical NIC overhead.
- **Frontend Dev-Time Vulnerabilities**: The React admin dashboard build tooling contains 7 low/moderate dev-time dependencies inherited through nested `tailwindcss@3` build-chain dependencies (`braces`, `postcss-selector-parser`). While Vite client bundle production builds emit static HTML/JS/CSS without backend server execution, upgrading to Tailwind v4 / Vite modern plugins is tracked for post-prototype maintenance.
- **Project Freeze Boundary**: As of Phase 20, all features across all 21 phases (0–20) are frozen. No new features, speculative abstractions, or out-of-scope proxy protocols may be added without Project Owner review.








