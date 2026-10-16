# ARGUS AI — Policy Configuration and Precedence Specification

This document defines the declarative policy configuration model, destination classification rules, inspection matrix, and Decision Precedence Table for **ARGUS AI**, established in **Phase 4** and extended in **Phase 18**.

---

## 1. Overview and Core Invariants

1. **Deterministic Authority**: All security decisions (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`) are governed by deterministic evaluation of versioned declarative policies.
2. **Immutable Precedence**: Mandatory policy rules and destination denial rules strictly supersede risk scores, LLM opinions, and advisory findings.
3. **Explicit Inspection Status**: Absence of content inspection does not imply safety. Decision D2 defines explicit outcomes for all non-inspected traffic across destination classes.
4. **No Code Execution**: Policies are pure declarative data schemas (JSON). No untrusted expressions, eval statements, or dynamic scripts are permitted.

---

## 2. Policy Structure

A policy document (`PolicyConfig`) contains the following validated sections:

- **`schema_version`**: e.g. `"1.0.0"`.
- **`policy_id`**: Unique string identifier (e.g. `"default-baseline-policy"`).
- **`destination_categories`**: Explicit lists of hostnames/domains.
- **`rules`**: Ordered list of declarative mandatory and advisory rules.
- **`inspection_policy`**: Complete 32-entry matrix for `inspection_status` x `destination_class`.
- **`failure_policy`**: Behavior when analysis is unavailable or incomplete.
- **`precedence_table`**: Normative row evaluation order.
- **`risk_thresholds`**: Cutoffs for numerical risk scores (0–100).

---

## 3. Destination Categories

Destinations are classified locally based on configured hostname lists:

| Category | Definition | Default Behavior |
|---|---|---|
| **APPROVED** (`allow_list`) | Trusted corporate or verified third-party endpoints. | Inspected clean traffic allowed; metadata tunnels allowed with recorded limitation. |
| **RESTRICTED** (`restrict_list`) | Sensitive partner APIs or monitored external services. | Inspected clean traffic warned; uninspected traffic warned or escalated. |
| **PROHIBITED** (`deny_list`) | Known malicious, unauthorized, or data-exfiltration endpoints. | Unconditionally **BLOCKED** regardless of content or inspection status. |
| **UNKNOWN** (default) | Any host not explicitly present in allow, restrict, or deny lists. | Treated conservatively: uninspected traffic escalated or blocked; PII exfiltration blocked. |

> [!IMPORTANT]
> **No Overlapping Destinations**: A destination host cannot appear in more than one list. Any overlapping host (e.g. in both `allow_list` and `deny_list`) causes immediate, loud validation failure upon loading.

---

## 4. Decision Precedence Table (Section 5)

The Decision Engine evaluates the following normative rows in strict order. The first applicable row determines the baseline outcome, and subsequent rows may only make the decision stricter (`BLOCK` > `ESCALATE` > `WARN` > `ALLOW`), never more lenient:

1. **Row 1: Internal Error or Invalid Policy**:
   - Triggers configured failure policy (fail-closed test default: `BLOCK` or `ESCALATE`). Never silent `ALLOW`.
2. **Row 2: Mandatory BLOCK Rule Matched**:
   - Unconditionally produces `BLOCK`. Stands even if agents failed or risk score is zero.
3. **Row 3: Other Explicit Policy Rule Actions**:
   - Evaluates remaining matching rules (deny, warn, escalate); strictest action wins.
4. **Row 4: Inspection Status != Inspected**:
   - Applies the Inspection Policy Matrix for `(inspection_status, destination_class)`.
5. **Row 5: Incomplete Analysis (`analysis_complete == false`)**:
   - An individual agent failed or timed out. Applies failure policy for incomplete analysis (defaults to `ESCALATE`).
6. **Row 6: Risk Score Thresholds**:
   - Calibrated risk score may raise the outcome to `WARN` or `ESCALATE`. A risk score alone **never** produces `BLOCK`.
7. **Row 7: Default Fallback**:
   - Produces `ALLOW` if all checks completed without findings or policy restrictions.

---

## 5. Inspection Policy Matrix (Owner Decision D2)

Owner Decision **D2** (Balanced Security Matrix) explicitly maps every combination of `InspectionStatus` (8 values) and `DestinationClass` (4 values):

| `inspection_status` | APPROVED | RESTRICTED | UNKNOWN | PROHIBITED |
|---|---|---|---|---|
| `inspected` | `ALLOW` | `WARN` | `WARN` | `BLOCK` |
| `metadata_only` | `ALLOW` (limit recorded) | `WARN` | `ESCALATE` | `BLOCK` |
| `unsupported_content_type` | `ALLOW` (limit recorded) | `WARN` | `ESCALATE` | `BLOCK` |
| `unsupported_protocol` | `ALLOW` (limit recorded) | `WARN` | `ESCALATE` | `BLOCK` |
| `body_too_large` | `WARN` | `ESCALATE` | `BLOCK` | `BLOCK` |
| `extraction_failed` | `WARN` | `ESCALATE` | `BLOCK` | `BLOCK` |
| `not_attempted` | `ALLOW` (limit recorded) | `ESCALATE` | `ESCALATE` | `BLOCK` |
| `analysis_unavailable` | `ESCALATE` | `ESCALATE` | `BLOCK` | `BLOCK` |

*Note: Incomplete tables missing any cell fail loudly during policy schema validation.*

---

## 6. Failure Policy (Owner Decision D3)

Owner Decision **D3** establishes:
- **Security Test Default**: `fail-closed` (refuses in-scope requests when the analysis service is unavailable).
- **Runtime Configurable**: Deployments can select `mode: fail-open` via `FAILURE_POLICY` environment variable if business continuity mandates forwarding during outages.
- **Audit Logging**: Any fallback enforcement records an explicit reason code indicating that failure policy, rather than normal inspection, governed the decision.

---

## 4. Destination Classification and Safe Normalization (Phase 6)

The **Destination Trust / Context Agent** classifies destination hosts using strictly local configuration:
1. **Four Canonical Classes**:
   - `approved`: Whitelisted enterprise destinations (e.g. `localhost`, `127.0.0.1`, `approved.corp.local`).
   - `restricted`: Authorized partner or sensitive internal destinations (e.g. `partner-api.external.com`, `restricted.corp.local`).
   - `unknown`: Any destination not listed in local configuration. **Unknown is never mislabeled as malicious; no reputation claims are made.**
   - `prohibited`: Explicitly denylisted destinations subject to mandatory blocking (e.g. `prohibited.test`).

2. **Safe Host Normalization Pipeline (`normalize_host`)**:
   - **Scheme & Path Stripping**: Safely strips `http://`, `https://`, URL paths, query parameters, and fragments.
   - **Port Canonicalization**: Extracts and strips explicit ports from hostnames, IPv4, and bracketed IPv6 (`[::1]:8081` -> `::1`).
   - **FQDN Normalization**: Strips trailing dots (e.g. `host.` -> `host`) and converts ASCII characters to lowercase.
   - **Lookalike / IDN Homoglyph Resistance**: Encodes non-ASCII Unicode characters into ASCII Punycode (`uts46=True`). Homoglyphic spoofing attempts (e.g., Cyrillic 'о' mimicking Latin 'o') yield Punycode domains (e.g. `xn--...`) that fail exact-match checks against the ASCII allow-list and safely fall through to `unknown`.
   - **Malformed / Missing Inputs**: Gracefully handled without unhandled exceptions; assigned to `unknown` with limitations recorded.

---

## 5. Policy Evaluation Agent (Phase 6)

The **Policy Evaluation Agent** evaluates normalized event metadata, content findings, destination classification, and optional authorized session attributes against the versioned policy:
1. **Deterministic Rule Matching**:
   - **Destination-Only Rules**: Rules with `category="*"` match based solely on destination class (e.g. `POL-MAND-PROHIB-001`).
   - **Content-Only Rules**: Rules matching specific finding categories (e.g. `synthetic_secret`) or detector rule IDs (e.g. test markers).
   - **Combined Rules**: Rules requiring simultaneous content finding match and destination class match (e.g. `POL-MAND-PII-RESTRICT` matching `synthetic_pii` to an `unknown` destination).
2. **Mandatory vs Advisory Actions**:
   - `mandatory`: Actions that the Deterministic Decision Engine must enforce (e.g. `BLOCK`). Cannot be overridden by low risk scores or LLM opinions.
   - `advisory`: Informational findings (e.g. `WARN`, `ESCALATE`) that contribute to risk assessment and explanations.
3. **Fail-Visible Policy Configuration**:
   - If policy configuration is malformed, missing required fields, or exhibits conflicting destination categories, `PolicyEvaluationAgent` marks status as `FAILED` (`error_code="INVALID_POLICY_CONFIGURATION"`). It **never silently disables security controls or defaults to an unsafe allow**.
4. **Authority Boundary**:
   - The Policy Evaluation Agent returns structured findings and recommended actions; it possesses **zero network enforcement authority**. Final enforcement decisions remain strictly with the Decision Engine (Phase 8).

---

## 7. Concrete Network Enforcement and Failure Policy (Phase 11, Owner Decision D5)

Phase 11 connects analysis results directly to actual network enforcement actions in the `ArgusProxyAdapter`:

### 1. Concrete Enforcement Actions per Decision (Owner Decision D5)
- **`ALLOW` (`enforcement_status = forwarded`)**:
  - Request is forwarded upstream to destination without body modification.
  - Client correlation ID (`X-ARGUS-Request-ID`) is preserved unchanged.
- **`BLOCK` (`enforcement_status = blocked`)**:
  - Request is **refused before any upstream connection is initiated**.
  - Returns `HTTP 403 Forbidden` with JSON refusal details (`policy_decision`, `rule_ids`, `reason_codes`, `correlation_id`).
  - Zero bytes are transmitted to the upstream destination.
  - Non-receipt is verified using independent destination simulator receipt store and positive control absence checks.
- **`WARN` (`enforcement_status = forwarded_with_warning`)**:
  - Request is forwarded upstream to destination.
  - Injects `X-ARGUS-Warning` header into the upstream request (`rules=...;reasons=...`).
  - Propagates `X-ARGUS-Warning` header back to client in the HTTP response.
  - Flagged in operational audit.
- **`ESCALATE` (`enforcement_status = escalated`)**:
  - Request is **held and NOT forwarded upstream** (no approval release workflow exists).
  - Returns `HTTP 403 Forbidden` with `"held for administrative review"` detail payload.
  - Proven non-forwarded via independent receipt absence and positive control check.

### 2. Failure Policy Semantics (Owner Decision D3)
When the Analysis API is unavailable (connection refused, network outage), times out, returns invalid schemas, or experiences auth failure:
- **`fail_closed` (Default in Test/Security Mode)**:
  - Refuses **ALL in-scope requests** before upstream connection.
  - Returns `HTTP 503 Service Unavailable` with explicit detail indicating analysis outage.
  - Invariant: Invalid analysis responses never silently masquerade as `ALLOW`.
- **`fail_open` (Configurable for High-Availability Deployments)**:
  - Forwards in-scope requests upstream to maintain business continuity.
- **Failure Audit Recording**:
  - In both modes, the operational log explicitly records `is_failure_policy: true`, `enforcement_error_code` (e.g. `ANALYSIS_SERVICE_OUTAGE`, `ANALYSIS_SERVICE_TIMEOUT`, `ANALYSIS_AUTH_FAILURE`, `ANALYSIS_SCHEMA_MISMATCH`), and descriptive failure reasons.

### 3. Interim Append-Only JSONL Enforcement Log
Every in-scope request writes an immutable sanitized record to `data/enforcement.jsonl`:
- Every entry carries the unique request correlation ID.
- Separates `policy_decision` and `enforcement_status`.
- Guarantees zero raw payload content, secrets, or auth tokens are stored.

---

## 8. Inspection Status, Limits, and Supported Traffic Classification (Phase 12, Owner Decision D2)

Phase 12 implements and formally verifies the classification logic for all eight immutable `InspectionStatus` values and strict body limits:

### 1. The 8 Tripartite Inspection Statuses
- **`inspected`**: Standard HTTP/HTTPS request, body decoded cleanly within limits.
- **`metadata_only`**: Empty request bodies (`content_length == 0`) or HTTPS CONNECT tunnel handshakes. Never classified as "inspected" or "clean".
- **`unsupported_content_type`**: Binary or unparsed formats (`image/*`, `application/octet-stream`, `audio/*`, `video/*`) and unsupported encodings (`br`, `zstd`).
- **`unsupported_protocol`**: Unbuffered streaming (`text/event-stream`), WebSocket upgrades, or HTTP/3 (QUIC).
- **`body_too_large`**: Raw body > `max_request_body_bytes`, decompressed stream > `max_decompressed_bytes`, or decompression expansion ratio > `max_decompression_ratio`.
- **`extraction_failed`**: Decompression error (corrupted gzip/zlib stream), malformed UTF-8 in declared text, or Content-Length truncation.
- **`not_attempted`**: Static safe assets (`.css`, `.ico`, `.woff`) or explicit bypass header (`X-ARGUS-Bypass-Inspection`).
- **`analysis_unavailable`**: Analysis API outage, timeout, or unreachable service.

### 2. Hard Limits and Safe Decompression Guardrails
- **`max_request_body_bytes`**: 1 MB (1,048,576 bytes).
- **`max_decompressed_bytes`**: 1 MB (1,048,576 bytes) enforced via chunked streaming decompression (`zlib.decompressobj`).
- **`max_decompression_ratio`**: 20.0 (detects and aborts compression bombs before memory exhaustion).
- **`analysis_timeout_seconds`**: 5.0 seconds.

### 3. Decision Handling via Owner Decision D2 (Balanced Security Matrix)
When traffic is uninspected or partially inspected, policy decisions follow the 32-cell D2 matrix:
- **`APPROVED` + `body_too_large`**: `WARN` (`forwarded_with_warning`).
- **`UNKNOWN` + `body_too_large`**: `BLOCK` (`blocked` with HTTP 403).
- **`APPROVED` + `extraction_failed`**: `WARN` (`forwarded_with_warning`).
- **`UNKNOWN` + `extraction_failed`**: `BLOCK` (`blocked` with HTTP 403).
- **`APPROVED` + `metadata_only`**: `ALLOW` (`forwarded` with limitation logged).
- **`UNKNOWN` + `metadata_only`**: `ESCALATE` (`escalated` before upstream).
- Full specification in `docs/supported_traffic.md`.

---

## 9. Policy Management, Versioning, and Admin Safety (Phase 18, Owner Decisions D9 & D10)

Phase 18 extends the Phase 4 declarative policy schema with versioning, strict validation, safe diffing, multi-role authorization, an explicit activation workflow, and immutable audit logs:

### 1. Declarative Condition Model and Code Injection Defenses
- **Schema Extension**: The policy schema is extended (not redefined) by adding `policy_version`, `created_by`, `created_at`, `is_active`, and `parent_version` to `PolicyConfig`.
- **Declarative Operators Only**: Individual policy rules support only explicit, declarative operators:
  - `equals`: Exact equality on scalar attributes.
  - `in`: Membership checks in predefined string lists.
  - `contains`: Substring matching within path or content metadata.
  - `gte`: Numerical threshold comparisons.
- **Dynamic Execution Rejection**: Unknown operators, malformed expressions, and any dynamic code evaluation patterns (`exec`, `eval`, `import`, `__`, `lambda`, `subprocess`, `<script>`, `{{`, `}}`, `;`) are strictly rejected with HTTP 422 Unprocessable Entity during schema loading and validation.
- **Rule ID Hygiene**: Rule identifiers are constrained to alphanumeric characters, dashes, dots, and underscores (`^[A-Za-z0-9._-]+$`).

### 2. Mandatory Safeguards and Self-Lockout Prevention
Candidate policies cannot silently weaken or remove ARGUS core safety controls:
1. **Synthetic Secret Safeguard**: A mandatory `BLOCK` rule for `category="synthetic_secret"` or detector match must always remain active.
2. **Prohibited Destination Safeguard**: A mandatory `BLOCK` rule for `prohibited` destinations must always remain active.
3. **Inspection Matrix Safeguard**: Prohibited destinations must evaluate to `BLOCK` under ALL eight inspection statuses; mapping prohibited destinations to `ALLOW`, `WARN`, or `ESCALATE` is strictly rejected.
4. **Self-Lockout Prevention**: Loopback addresses (`localhost`, `127.0.0.1`) cannot be added to `deny_list`.
5. **Fail-Closed Outage Safety**: Failure policy outage decision cannot be weakened to `ALLOW`.

### 3. Server-Side Multi-Role Authorization (D9 Mechanism & D10 Approval)
Authorization is strictly enforced server-side on every API endpoint:
- **Mutation Operations (`admin` role required)**:
  - `POST /api/v1/policy/versions`: Create new draft version (`is_active=False`).
  - `POST /api/v1/policy/versions/{version_string}/activate`: Explicitly activate a policy version.
  - `POST /api/v1/policy/rollback`: Rollback to a previously activated policy version.
  - Non-admin roles (`viewer`, `auditor`) or missing admin keys receive `HTTP 403 Forbidden` or `HTTP 401 Unauthorized`.
- **Read Operations (`admin`, `viewer`, `auditor` permitted)**:
  - `GET /api/v1/policy`: View active live configuration.
  - `GET /api/v1/policy/versions`: List all stored versions.
  - `GET /api/v1/policy/versions/{version_string}`: View detailed configuration.
  - `GET /api/v1/policy/audit`: View paginated immutable audit logs.
  - `POST /api/v1/policy/validate`: Dry-run validation of policy candidates.

### 4. Explicit Activation Workflow and Runtime Hot-Swap
1. **Draft Stage**: Policies are submitted to `/api/v1/policy/versions`. They are validated for syntax and mandatory safeguards, assigned a unique version string, and stored as inactive (`is_active=False`).
2. **Explicit Activation**: An authorized admin calls `POST /api/v1/policy/versions/{version_string}/activate` with a mandatory explanation `reason` (minimum 3 characters).
3. **Runtime Hot-Swap**: The database transaction sets `is_active=True` on the target version, deactivates all others, records an audit log entry, and immediately updates the live in-memory orchestrator and decision engine without restarting the gateway.
4. **Decision Attribution**: Every event analyzed by `/api/v1/analyze` records the exact `policy_version` used to render the decision in its response and audit database row.

### 5. Immutable Policy Audit Log (`policy_audit_logs`)
All administrative policy actions generate an immutable audit entry:
- **Tracked Actions**: `initial_seed`, `create_draft`, `activate`, `rollback`.
- **Audit Columns**: `id`, `action`, `actor`, `role`, `timestamp_utc`, `before_version`, `after_version`, `diff_summary`, `reason`.
- **Safe Structural Diffing**: Computes rule differences (added, removed, modified) and destination changes between versions. Transient content or secrets are never stored.



