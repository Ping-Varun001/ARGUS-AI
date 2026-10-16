# ARGUS AI — End-to-End Data Flow Specification

> **Phase**: Established in Phase 3 (Updated whenever pipeline or data contracts change)  
> **Source of Truth**: [`docs/blueprint.md`](blueprint.md)

---

## 1. High-Level Data Flow Diagram

```text
[1. Client] 
     |  HTTP/HTTPS Request
     v
[2. Proxy Adapter (mitmproxy)]
     |  - Assigns Correlation ID: `X-ARGUS-Request-ID`
     |  - Determines `inspection_status` (inspected, metadata_only, etc.)
     |  - Redacts Auth/Cookies from logged headers
     |  - Holds body in transient in-memory field: `inspectable_content`
     v
[3. Analysis API (FastAPI)]
     |  - Authenticates via header `X-ARGUS-API-Key`
     |  - Validates `NormalizedEvent` schema and size limits
     v
[4. Staged Orchestrator]
     |
     +--> STAGE 1 (Concurrent)
     |      |-- Content Inspection Agent (regex & secret detectors)
     |      |-- Destination Trust Agent (categorizes host/domain)
     |      +-- Behavior / Insider-Risk Agent (session history signals)
     |
     +--> STAGE 2 (Dependent)
     |      +-- Policy Evaluation Agent (matches deterministic rules)
     |
     +--> STAGE 3 (Dependent)
     |      |-- Risk Assessment Agent (computes 0–100 composite score)
     |      +-- Deterministic Decision Engine (Applies Decision Precedence Table)
     |            Output: ALLOW | WARN | BLOCK | ESCALATE
     |
     +--> STAGE 4 (Post-Decision)
            +-- Explanation Agent (produces evidence-grounded justification)
     v
[5. Analysis Response to Proxy]
     |  Returns `AnalysisResponse` with decision, risk score, and explanation
     v
[6. Proxy Gateway Enforcement]
     |
     |-- Decision == BLOCK:
     |      Terminates flow; returns HTTP 403 denial to client; drops upstream
     |
     |-- Decision == ALLOW:
     |      Forwards request upstream to destination
     |
     |-- Decision == WARN:
     |      Forwards upstream; appends `X-ARGUS-Warning` header; flags in audit
     |
     +-- Decision == ESCALATE:
            Holds / blocks flow; records escalated status for admin review
     v
[7. Persistence & Verification]
     |-- Controlled Destination: logs request in independent receipt log
     |-- PostgreSQL Audit Store: persists sanitized event, findings, decision, enforcement
     +-- Admin Dashboard: visualizes audit events without raw content
```

---

## 2. Transient Content Lifecycle & Privacy Boundary
A foundational invariant of ARGUS AI is the **strict transient lifecycle** of inspectable text:

```text
+-------------------------------------------------------------------------+
| TRANSIENT IN-MEMORY DOMAIN (RAM ONLY)                                   |
|                                                                         |
|  mitmproxy hook ---> NormalizedEvent.inspectable_content ---> Detectors |
|                                                                         |
|  * Never serialized to disk                                             |
|  * Excluded from __repr__ and __str__                                   |
|  * Excluded from model_dump() and model_dump_json()                     |
|  * Excluded from error stack traces                                     |
+-------------------------------------------------------------------------+
                                    |
                                    | [Stripped / Redacted]
                                    v
+-------------------------------------------------------------------------+
| PERSISTENT / AUDIT DOMAIN                                               |
|                                                                         |
|  Finding.redacted_evidence ---> StoredEventRecord ---> PostgreSQL DB    |
|  (e.g., "API_KEY=[REDACTED]")   (Metadata only)        Admin Dashboard  |
+-------------------------------------------------------------------------+
```

---

## 3. Detailed Step-by-Step Flow

### Step 1: Interception and Classification (mitmproxy)
- The test client directs a synthetic HTTP request to the proxy gateway.
- An async mitmproxy hook intercepts the request before upstream transmission.
- The hook extracts or generates the correlation request ID (`X-ARGUS-Request-ID`).
- The proxy determines `inspection_status`:
  - If ordinary HTTPS CONNECT tunnel without authorized TLS lab: `metadata_only`.
  - If plaintext HTTP or authorized decrypted TLS: `inspected`.
  - If oversized body (> 1MB): `body_too_large`.
  - If unsupported MIME: `unsupported_content_type`.

### Step 2: Request Normalization
- The proxy builds a `NormalizedEvent` object.
- Request headers are sanitized (passwords, bearer tokens, cookies redacted).
- The raw text/body is assigned to `inspectable_content` strictly in memory.

### Step 3: Analysis API Dispatch
- The proxy sends `POST /api/v1/analyze` to `http://127.0.0.1:8000`.
- The request includes the pre-shared authentication header: `X-ARGUS-API-Key`.
- The API validates schema, types, allowed metadata, and size constraints.
- In Phase 3, the API returns a clearly marked `AnalysisResponse(is_placeholder=True)`. Multi-agent orchestration is connected in Phase 8.

### Step 4: Staged Analysis Pipeline (Phases 4–8)
- **Stage 1**: Detectors run against `inspectable_content` (producing `Finding` models with masked evidence), while destination categorization resolves destination class.
- **Stage 2**: Policy agent evaluates mandatory rules against findings.
- **Stage 3**: Risk agent calculates calibrated score (0–100); Deterministic Decision Engine executes the **Decision Precedence Table**:
  1. Internal error / invalid policy -> configured failure policy (fail-closed in test).
  2. Mandatory BLOCK rule matched -> BLOCK.
  3. Explicit policy rule actions (deny/warn/escalate) -> strictest wins.
  4. inspection_status != inspected -> apply inspection policy matrix.
  5. analysis_complete == false -> apply incomplete analysis failure policy.
  6. Risk score thresholds -> may raise to WARN or ESCALATE (score alone never causes BLOCK).
  7. Otherwise -> ALLOW.
- **Stage 4**: Explanation agent formats grounded reasons.

### Step 5: Proxy Enforcement
- The proxy receives the `AnalysisResponse`.
- If decision is `BLOCK`: proxy returns HTTP 403 to client and cancels upstream connect.
- If decision is `ALLOW`: proxy forwards flow upstream.
- If decision is `WARN`: proxy forwards with `X-ARGUS-Warning` header.
- The proxy records the actual `EnforcementResult`.

### Step 6: Independent Verification, Audit Persistence, and 5-Way Correlation
- **Controlled Destination Verification**:
  - For `ALLOW` and `WARN` traffic: The destination simulator receives the forwarded request, parses `X-ARGUS-Request-ID`, and records receipt metadata (SHA256 hash and byte size) in its independent store.
  - For `BLOCK` and `ESCALATE` traffic: The destination receipt log confirms absence; verified via the positive-control reachability helper (`verify_absence_with_positive_control`).
- **Relational Audit Persistence (`AuditService`)**:
  - `StoredEventRecord`, `PolicyDecisionRecord`, `AgentRunRecord`, `FindingRecord`, and `EnforcementRecord` are persisted transactionally to PostgreSQL.
  - Separate database columns store the tripartite status dimensions (`policy_decision`, `inspection_status`, `enforcement_status`).
  - Zero raw inspectable content or sensitive authorization headers are stored.
- **Audit Write Failure Handling (D8)**:
  - If the database write fails (e.g. database offline, connection timeout), the failure is flagged in application state (`last_audit_write_failed=True`), logged as a critical alert, and emergency-logged to `data/emergency_audit_fallback.jsonl`. It is never silently swallowed.
- **5-Way Linked Evidence Correlation Chain**:
  Every end-to-end transaction maintains a verifiable chain of evidence linked by the immutable Request/Correlation ID (`X-ARGUS-Request-ID`):
  1. **Proxy Gateway Log**: Interception lifecycle events recorded with correlation ID.
  2. **Analysis Result**: Schema-validated response (`AnalysisResponse`) with evaluated rules and decision.
  3. **Enforcement Record**: Gateway network action record (`EnforcementResult`) with status code and action taken.
  4. **Destination Simulator Receipt**: Independent destination proof of arrival (or positive-control verified absence).
  5. **Audit Database Row**: Queryable database records across `events`, `policy_decisions`, and `enforcement_results`.

### Step 7: Administrative Event Query & Audit Access (Phase 14)
- **Authentication (D9)**: The administrative client requests audit records via `GET /api/v1/events` or `GET /api/v1/events/{event_id}`, authenticating with `X-ARGUS-Admin-Key`.
- **Query Validation & Injection Defense**:
  - Filters (`decision`, `inspection_status`, `enforcement_status`, `destination_host`, `start_time`, `end_time`) and pagination (`page`, `page_size` max 200) are schema-validated.
  - Sort fields are restricted to a strict allowlist to guarantee SQL injection safety.
- **Auditable Event Delivery**:
  - Summary views provide metadata, timing, and separate tripartite statuses.
  - Detail views provide full linked agent runs, sanitized findings with masked evidence, and decision explanations.

### Step 8: Dashboard Live Telemetry and Event Inspection (Phase 17)
- The React + TypeScript dashboard polls or queries `GET /api/v1/events` using `X-ARGUS-Admin-Key`.
- Renders real stored values: timestamp, destination host, tripartite status tags, masked findings, risk tier badges, and correlation IDs.
- Provides immediate visual distinction between authoritative `policy_decision` and observed `enforcement_status`.
- Renders zero raw payloads or credentials to enforce client-side privacy.

### Step 9: Policy Mutation, Version Activation, and Audit Diffing (Phase 18)
- Admin submits declarative policy YAML/JSON via `POST /api/v1/admin/policies`.
- Validator verifies mandatory safeguards (`POL-MAND-SEC-001`, `POL-MAND-DEST-PROHIBITED`) are intact and syntax is declarative.
- Upon activation (`POST /api/v1/admin/policies/{version}/activate`), creates an immutable `policy_versions` audit log entry with actor, UTC timestamp, and safe diff.
- The new active policy version is atomically adopted by the orchestrator for subsequent request decisions.

### Step 10: Authorized TLS Inspection Feasibility Path (Phase 19)
- Dedicated test client configured with project test CA initiates TLS handshake to controlled destination.
- mitmproxy terminates client TLS using dynamically generated server cert signed by project CA, and establishes upstream TLS to destination.
- Request body is decrypted in memory, normalized into `NormalizedEvent(inspection_status=INSPECTED)`, and passed to the Analysis API.
- If upstream TLS handshake fails or client certificate is untrusted, the flow is terminated with an explicit TLS error reason code.

### Step 11: Benchmark Data Collection and Metric Aggregation (Phase 20)
- `EvaluationRunner` coordinates 39 labelled items across detection, latency, proxy overhead, enforcement receipts, and agent reliability.
- Emits atomic latency distributions, classification confusion matrices, and destination absence proofs.
- Serializes verified empirical measurements to `data/evaluation/latest_evaluation_report.json`.

