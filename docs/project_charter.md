# ARGUS AI — Project Charter

## 1. Project Mission and Overview
**ARGUS AI** is a research prototype for enterprise sensitive-data protection and insider-risk detection. It observes supported network traffic explicitly routed through a configured security proxy, determines whether request content is available for inspection, analyses inspectable prompts and supported document uploads, evaluates policy and destination context, assembles risk signals, makes a deterministic policy decision, enforces that decision where supported, and records an auditable explanation.

ARGUS AI is designed as a demonstrable, rigorously verified final-year project prototype. It does not claim universal enterprise traffic protection or serve as a commercial drop-in replacement for enterprise-scale DLP, SWG, or endpoint security solutions.

---

## 2. Primary Integration Architecture
- **Single Integration Path**: The only approved and supported integration is the **Proxy Security Gateway** using **mitmproxy** with Python lifecycle hooks. No secondary integration approach (such as browser extensions, endpoint drivers, or raw packet sniffing) is in scope.
- **Decoupled Core Analysis**: The proxy adapter communicates with the core analysis service via a typed HTTP contract over FastAPI. The core analysis system and multi-agent workflows remain modular and decoupled from proxy plumbing so components can be tested and reused independently.
- **Localhost and Shared Secret Binding**: The proxy-to-analysis API and event endpoints bind to `127.0.0.1` by default and require a shared secret header (`X-ARGUS-API-Key`) to prevent unauthorized local processes from forging decisions or accessing audit data.

---

## 3. High-Level Flow and Multi-Agent Design
The architecture operates under a staged, dependency-ordered pipeline:

1. **Test Client**: Explicitly configured client routes traffic through the proxy gateway.
2. **Proxy Gateway (mitmproxy)**:
   - Async request hook intercepts the flow before upstream transmission.
   - Assigns a correlation ID (`X-ARGUS-Request-ID`).
   - Determines `inspection_status` and extracts inspectable content into a transient in-memory structure.
3. **Analysis Service (FastAPI)**:
   - Accepts validated Pydantic contract containing request metadata and transient content.
   - Executes the staged orchestrator with strict deadlines and bounded execution.
4. **Staged Multi-Agent Workflow**:
   - **Stage 1 (Concurrent / Independent)**:
     - **Content Inspection Agent**: Deterministic sensitive-data detectors (PII, credentials, proprietary markers) and synthetic pattern matching.
     - **Destination Trust Agent**: Destination domain/IP categorization against explicitly configured local policy.
     - **Behavior / Insider-Risk Agent**: Contextual risk signals (e.g., volume/rate anomaly, off-hours, sensitivity trends).
   - **Stage 2 (Dependent)**:
     - **Policy Evaluation Agent**: Evaluates mandatory deterministic policy rules against Stage 1 findings and destination class.
   - **Stage 3 (Dependent)**:
     - **Risk Assessment Agent**: Computes calibrated risk score (0–100) based on validated evidence and inspection status.
     - **Deterministic Decision Engine**: The **sole final authority** for policy decisions. Combines mandatory policy rules, risk scores, inspection status, and failure policies according to the strict **Decision Precedence Table**.
   - **Stage 4 (Post-Decision)**:
     - **Explanation Agent**: Generates an evidence-grounded, auditable justification explaining why the decision was made. The Explanation Agent **cannot** alter or override the decision.
5. **Proxy Enforcement**:
   - Proxy executes network action: forward, block (HTTP 403 response before upstream connect), or handle WARN/ESCALATE.
   - Records actual `enforcement_status` (not just intended decision).
6. **Persistence & Verification**:
   - **Audit Repository**: Persists event metadata, sanitized agent findings, risk score, rule matches, and enforcement outcome to PostgreSQL (raw inspectable content is excluded).
   - **Controlled Destination & Independent Receipt Log**: Receives forwarded requests and logs request IDs independently. Blocked requests are verified by absence in this independent log (after positive control reachability checks).
   - **Administrator Dashboard**: React/TypeScript/Vite dashboard allowing administrators to inspect events, audit trails, and policy status.

---

## 4. Decision and Status Models

### 4.1 Policy Decisions (Immutable Enum)
- `ALLOW`: Traffic is permitted to proceed upstream.
- `WARN`: Traffic is permitted with a warning returned/logged, or flagged for administrator visibility.
- `BLOCK`: Traffic is rejected before upstream forwarding; client receives a policy denial.
- `ESCALATE`: Traffic is held/deferred or flagged for administrator review without immediate uninspected clearance.

### 4.2 Three Distinct Status Dimensions
ARGUS AI maintains strict separation between the following three fields on every analyzed event:
1. `policy_decision`: The decision reached by the deterministic Decision Engine (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`).
2. `inspection_status`: The factual state of payload visibility (`inspected`, `metadata_only`, `unsupported_content_type`, `unsupported_protocol`, `body_too_large`, `extraction_failed`, `not_attempted`, `analysis_unavailable`).
3. `enforcement_status`: The actual network action recorded by the proxy (`forwarded`, `blocked`, `warning_returned`, `forwarded_with_warning`, `escalated`, `enforcement_failed`, `not_applicable`).

---

## 5. Trust Boundaries and Safety Constraints
1. **Client Traffic is Untrusted Input**: All headers, payloads, query parameters, and attached documents are untrusted.
2. **Transient In-Memory Content**: Inspectable text and extracted document strings exist strictly in transient memory during an active analysis call. Inspectable content is never written to logs, debug reprs, audit database tables, or dashboard views.
3. **Agents Return Evidence, Never Actions**: Specialized agents return structured Pydantic findings, reason codes, confidence/severity ratings, and limitations. Agents never execute shell commands, modify network flows, or make final enforcement decisions.
4. **Deterministic Decision Authority**: The Deterministic Decision Engine has exclusive authority over decisions. Mandatory rules cannot be overridden by risk scores, agent opinions, or LLM-generated explanations.
5. **No External LLM Calls in Core Tests**: Unit, API, integration, and security tests run completely offline using deterministic detectors or mock provider adapters.
6. **Independent Proof of Enforcement**: A claim that a request was blocked is valid only when verified against the independent destination receipt log after passing a positive control test. A proxy log or API label alone is never accepted as proof.

---

## 6. Definition of Complete (Outcomes A–K)
The project is complete when all of the following criteria are met and proven:
- **A**: Safe synthetic request is forwarded and recorded in the controlled destination receipt log.
- **B**: Prohibited synthetic request is blocked by the proxy before upstream forwarding.
- **C**: The controlled destination's independent receipt log proves the blocked request never arrived (verified via positive control reachability and settle polling).
- **D**: Multiple analysis agents produce structured, schema-validated outputs coordinated by a staged orchestrator.
- **E**: The deterministic Decision Engine retains final authority over enforcement.
- **F**: The system separately records `policy_decision`, `inspection_status`, and `enforcement_status`.
- **G**: Administrators can review event metadata, agent findings, rule matches, risk scores, explanations, and enforcement results in the admin UI without exposing raw sensitive content by default.
- **H**: PDF and DOCX inspection works reliably for explicitly supported test cases within size and structure bounds.
- **I**: Unit, API, proxy integration, security regression, and evaluation tests run reproducibly.
- **J**: Setup, run, test, limitations, and demo instructions are fully documented.
- **K**: Evaluation results are measured from real test runs on synthetic datasets; no metrics or formulas are invented.

---

## 7. Explicit Non-Goals
The following are explicitly outside the scope of ARGUS AI:
- Intercepting third-party or production network traffic without explicit authorization.
- Bypassing TLS certificate pinning on client applications.
- Claiming that ordinary HTTPS CONNECT tunneling exposes encrypted request bodies.
- Claiming universal support for HTTP/3/QUIC, streaming uploads, all browsers, or proprietary upload protocols.
- Real-user surveillance or monitoring without governance and authorization.
- Autonomous agent tool execution (shell, browser, network scanners, or database mutations).
- Allowing an LLM to directly allow, block, or manipulate network traffic.
- Storing raw user prompts, files, credentials, auth tokens, or session cookies.
- Developing browser extensions or secondary client agents.
- Premature enterprise cloud multi-tenant deployment before local core stability.
