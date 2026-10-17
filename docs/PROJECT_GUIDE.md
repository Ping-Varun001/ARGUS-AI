# ARGUS AI — Complete System Guide, Architecture & Demonstration Manual

> **Document Version**: 1.0 (Phase 20 Project Freeze)  
> **Repository**: [ARGUS AI](file:///D:/ARGUS%20AI)  
> **Python Runtime**: Python 3.11.7 | **Frontend**: React 19 + TypeScript + Vite + Tailwind CSS

---

## 1. Executive Summary & Design Philosophy

**ARGUS AI** is a dual-tier proxy security gateway and multi-agent analysis platform designed to inspect, analyze, and enforce Data Loss Prevention (DLP) and policy rules on outbound enterprise HTTP/HTTPS traffic.

### Core Architectural Invariants
1. **Single Integration Path**: Built exclusively around `mitmproxy` + Python. No fragile browser extensions or custom TCP hook engines.
2. **Deterministic Decision Authority**: The [DeterministicDecisionEngine](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/decision_engine.py#L67) has absolute, final authority over `ALLOW`, `WARN`, `BLOCK`, and `ESCALATE`. **AI models and agent opinions never have network enforcement authority and cannot override mandatory policy rules.**
3. **Tripartite Status Separation**: Every request records three distinct, independent status dimensions:
   - `policy_decision`: `ALLOW` | `WARN` | `BLOCK` | `ESCALATE` (what policy dictated)
   - `inspection_status`: `inspected` | `metadata_only` | `unsupported_content_type` | `unsupported_protocol` | `body_too_large` | `extraction_failed` | `not_attempted` | `analysis_unavailable` (what ARGUS was able to see)
   - `enforcement_status`: `forwarded` | `blocked` | `warning_returned` | `forwarded_with_warning` | `escalated` | `enforcement_failed` (what the proxy actually did on the wire)
4. **Transient Content Privacy**: Inspectable request bodies exist **strictly in-memory** during Stage 1 analysis. They are never written to disk, persistent logs, database columns, or frontend UI payloads. Credentials and tokens are permanently redacted.
5. **Empirical Proof Standard**:
   - Forwarding is proven *only* when the independent [DestinationSimulator](file:///D:/ARGUS%20AI/src/argus_ai/destination/simulator.py#L33) receipt log records the request ID.
   - Blocking is proven *only* when the destination confirms the request is **absent** after a positive control check verifies the destination is reachable.

---

## 2. LLM Architecture: Which LLMs are Used & How?

The primary DLP and security pipeline operates **100% deterministically and locally without any external LLM dependencies**. AI capabilities are structured as an optional, supplemental capability.

### Supported LLM Providers and Models
- **Provider Interface**: Implemented via [BaseLLMProvider](file:///D:/ARGUS%20AI/src/argus_ai/providers/base.py#L94).
- **Offline Mock Provider**: [MockLLMProvider](file:///D:/ARGUS%20AI/src/argus_ai/providers/mock.py#L27) is used for all automated unit tests, integration tests, and reproducible benchmarks. It requires zero API keys and makes zero external network calls.
- **Generic HTTP / OpenAI-Compatible Provider**: [GenericHttpLLMProvider](file:///D:/ARGUS%20AI/src/argus_ai/providers/http_provider.py#L28) connects to any standard chat completion endpoint.

You can configure any LLM model via `.env` or system environment variables:
| Environment Variable | Description | Example Values |
|---|---|---|
| `ARGUS_LLM_ENABLED` | Master switch for AI capabilities | `false` (default) or `true` |
| `ARGUS_LLM_PROVIDER` | Provider type | `mock` (default) or `http` |
| `ARGUS_LLM_MODEL` | Target LLM model name | `gpt-4o`, `gpt-4o-mini`, `claude-3-5-sonnet`, `llama3:8b` |
| `ARGUS_LLM_API_KEY` | Provider API key | Secret API key or `Bearer ...` token |
| `ARGUS_LLM_BASE_URL` | Base URL of OpenAI-compatible API | `https://api.openai.com/v1` or `http://localhost:11434/v1` (Ollama) |

### LLM Security & Trust Boundaries
1. **Advisory Evidence Only**: An LLM completion is purely an advisory signal ([AgentResult](file:///D:/ARGUS%20AI/src/argus_ai/agents/contracts.py)). An LLM **cannot make network decisions** and **cannot override deterministic rules**.
2. **Schema-Validated Responses**: All LLM outputs must parse against strict Pydantic models ([LLMSemanticResult](file:///D:/ARGUS%20AI/src/argus_ai/agents/llm_agent.py#L64)). Malformed responses, halluncinations, or refusals are caught as schema errors and gracefully isolated.
3. **Prompt Injection Defense**: Untrusted payload text is isolated within `<untrusted_content>` tags with instructions forbidding command execution.
4. **Transient Redacted Context**: By default, only pre-redacted text snippets capped at 500 characters are sent to the provider.

---

## 3. The 7 Specialized Analysis Agents

All agents inherit from [BaseAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/base.py#L21) and return structured, schema-validated findings. They run across a sequenced **5-stage pipeline** coordinated by the [AnalysisOrchestrator](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/orchestrator.py#L44):

```
Outbound HTTP Request
        │
┌───────▼────────────────────────────────────────────────────────┐
│ Stage 1: Parallel Analysis (Thread Pool with Hard Timeouts)   │
│  ├── [ContentInspectionAgent]    (Regex / Token DLP Scan)      │
│  ├── [DestinationTrustAgent]     (Domain / Lookalike Check)    │
│  └── [BehaviorRiskAgent]         (Sliding-Window Session Risk) │
└───────┬────────────────────────────────────────────────────────┘
        │
┌───────▼────────────────────────────────────────────────────────┐
│ Stage 2: Sequential Policy Evaluation                          │
│  └── [PolicyEvaluationAgent]     (Declarative Condition Match) │
└───────┬────────────────────────────────────────────────────────┘
        │
┌───────▼────────────────────────────────────────────────────────┐
│ Stage 3: Composite Scoring & Grounded Explanation              │
│  ├── [RiskAssessmentAgent]       (0-100 Additive Score)        │
│  └── [ExplanationAgent]          (Rule-Grounded Audit Text)    │
└───────┬────────────────────────────────────────────────────────┘
        │
┌───────▼────────────────────────────────────────────────────────┐
│ Stage 4: Optional Supplemental AI                              │
│  └── [LLMAssistedAgent]          (Semantic Risk / Paraphrase)  │
└───────┬────────────────────────────────────────────────────────┘
        │
┌───────▼────────────────────────────────────────────────────────┐
│ Stage 5: Final Authoritative Decision                          │
│  └── [DeterministicDecisionEngine] (Rows 1-7 Precedence Table) │
└───────┬────────────────────────────────────────────────────────┘
        │
  Policy Decision: ALLOW | WARN | BLOCK | ESCALATE
```

### Detailed Agent Directory

#### 1. Content Inspection Agent
- **Class**: [ContentInspectionAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/content_agent.py#L21) in `src/argus_ai/agents/content_agent.py`
- **Stage**: Stage 1 (Parallel)
- **What It Does**: Scans transient in-memory payload text using deterministic, linear-time regular expressions and token matching.
- **What It Detects**: Synthetic test keys (`ARGUS_TEST_KEY_*`), synthetic AWS/OpenAI tokens, PII (SSN, Employee IDs), PCI (Credit Cards), email addresses, and explicit policy triggers.
- **Output**: Returns findings with token locations, matched detector names, and pre-redacted evidence snippets.

#### 2. Destination Trust & Context Agent
- **Class**: [DestinationTrustAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/destination_trust.py#L114) in `src/argus_ai/agents/destination_trust.py`
- **Stage**: Stage 1 (Parallel)
- **What It Does**: Evaluates destination hostname, IP, and URL against declarative trust lists.
- **Classification**: Categorizes targets into `approved`, `restricted`, `prohibited`, or `unknown`.
- **Lookalike & Punycode Defense**: Normalizes hostnames, strips trailing dots, decodes Punycode, and detects Unicode homoglyph lookalikes (e.g., Cyrillic characters mimicking Latin letters).
- **Scope Limit**: Operates strictly on local policies; makes zero uninspected external DNS or live threat reputation queries.

#### 3. Behavior / Insider-Risk Agent
- **Class**: [BehaviorRiskAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/behavior_agent.py#L82) in `src/argus_ai/agents/behavior_agent.py`
- **Stage**: Stage 1 (Parallel)
- **What It Does**: Analyzes historical traffic patterns for authorized pseudonymous session identifiers (`X-ARGUS-Session-ID`) over a sliding 1-hour window.
- **Evaluated Signals**:
  1. *Rapid Destination Switching*: An employee suddenly accessing multiple unapproved destinations.
  2. *Repeated Warnings*: Repeated attempts triggering policy warnings.
  3. *High-Frequency Request Bursts*: Abnormal request spikes indicative of automated scraping/exfiltration.
  4. *Off-Hours Activity*: Requests outside normal corporate operating hours.
- **Guarantees**: Adds up to +30.0 risk points to the composite score. Identifiable PII (emails, names, IP addresses) in session IDs is strictly rejected.

#### 4. Policy Evaluation Agent
- **Class**: [PolicyEvaluationAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/policy_evaluation.py#L80) in `src/argus_ai/agents/policy_evaluation.py`
- **Stage**: Stage 2 (Sequential)
- **What It Does**: Merges findings from Stage 1 (content, destination, and behavior) and matches them against active declarative policy rules.
- **Output**: Emits matched rule IDs (e.g. `POL-MAND-SEC-001`, `POL-DEST-PROHIBITED`) and recommended actions (`BLOCK`, `WARN`, `ESCALATE`, `ALLOW`).

#### 5. Risk Assessment Agent
- **Class**: [RiskAssessmentAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/risk_assessment.py#L99) in `src/argus_ai/agents/risk_assessment.py`
- **Stage**: Stage 3 (Sequential)
- **What It Does**: Computes a reproducible 0–100 risk score and level (`LOW`: 0–39, `MEDIUM`: 40–69, `HIGH`: 70–89, `CRITICAL`: 90–100) using the additive rubric documented in [docs/risk_rubric.md](file:///D:/ARGUS%20AI/docs/risk_rubric.md).
- **Core Invariant**: High or critical risk scores **never trigger network blocking (`BLOCK`)**. Blocking traffic strictly requires a mandatory policy rule.

#### 6. Explanation Agent
- **Class**: [ExplanationAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/explanation.py#L53) in `src/argus_ai/agents/explanation.py`
- **Stage**: Stage 3 (Sequential)
- **What It Does**: Constructs a transparent, human-readable audit justification citing exact rule IDs, matched findings, and risk levels.
- **Implementation**: Uses deterministic string templates by default. When an LLM is enabled, it can generate an optional safe paraphrase without altering facts or exposing secrets.

#### 7. LLM-Assisted Agent
- **Class**: [LLMAssistedAgent](file:///D:/ARGUS%20AI/src/argus_ai/agents/llm_agent.py#L94) in `src/argus_ai/agents/llm_agent.py`
- **Stage**: Stage 4 (Optional Supplemental)
- **What It Does**: Performs semantic risk assessment on ambiguous or subtle content (e.g., social engineering, prompt injection) and emits supplemental advisory findings.
- **Safe Fallback**: If the provider times out or returns an error, the agent logs `AgentStatus.FAILED` or `AgentStatus.SKIPPED` and the security pipeline completes normally.

---

## 4. Other Core Platform Components

### 1. Deterministic Decision Engine
- **Source**: [DeterministicDecisionEngine](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/decision_engine.py#L67) in `src/argus_ai/orchestrator/decision_engine.py`
- **Function**: The final authority in Stage 5. It evaluates the **7-row Decision Precedence Table**:
  - *Row 1*: Synthetic Secret Detected -> **`BLOCK`** (Mandatory)
  - *Row 2*: Prohibited Destination -> **`BLOCK`** (Mandatory)
  - *Row 3*: Policy Evaluation Rule Action -> **`BLOCK` / `ESCALATE` / `WARN` / `ALLOW`**
  - *Row 4*: Inspection Status Matrix (`D2-Balanced`) -> e.g. bomb cap or unsupported type on restricted destination -> **`BLOCK` / `ESCALATE`**
  - *Row 5*: Failure Policy (`D3-Fail-Closed`) -> API outage / incomplete analysis -> **`BLOCK` / `ESCALATE`**
  - *Row 6*: Risk Rubric Score -> Elevated score triggers **`ESCALATE`** or **`WARN`** (never `BLOCK`)
  - *Row 7*: Default Fallback -> **`ALLOW`**

### 2. Analysis Orchestrator & Pipeline
- **Source**: [AnalysisOrchestrator](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/orchestrator.py#L44) in `src/argus_ai/orchestrator/orchestrator.py`
- **Function**: Coordinates the 5-stage pipeline, spawns worker threads with timeouts (2.0s default) for Stage 1, records execution metrics, and handles agent registration via [AgentRegistry](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/registry.py#L71).

### 3. Proxy Gateway & mitmproxy Addon
- **Source**: [ArgusProxyAdapter](file:///D:/ARGUS%20AI/src/argus_ai/proxy/addon.py#L37) in `src/argus_ai/proxy/addon.py` & [ProxyServer](file:///D:/ARGUS%20AI/src/argus_ai/proxy/server.py#L63) in `src/argus_ai/proxy/server.py`
- **Function**: Hooks directly into `mitmproxy` lifecycle (`request`, `response`). Intercepts outbound traffic, streams bodies up to 1 MB cap, sends metadata and transient content to `POST /api/v1/analyze`, and enforces the decision:
  - `BLOCK` / `ESCALATE`: Terminates connection with HTTP `403 Forbidden` and error payload.
  - `WARN`: Injects `X-ARGUS-Warning` header and forwards traffic (`forwarded_with_warning`).
  - `ALLOW`: Forwards traffic cleanly upstream (`forwarded`).
  - Fail-Closed Outage: Returns HTTP `503 Service Unavailable`.

### 4. Controlled Destination Simulator & Receipt Log
- **Source**: [DestinationSimulator](file:///D:/ARGUS%20AI/src/argus_ai/destination/simulator.py#L33) in `src/argus_ai/destination/simulator.py`
- **Function**: An independent HTTP server running on port `8080`. It acts as the target server and maintains an isolated, in-memory receipt log recording SHA-256 hashes of incoming request bodies and request IDs. Enables mathematical proof that safe requests reached the destination and blocked requests were dropped.

### 5. Audit Database & Query API
- **Source**: [AuditRepository](file:///D:/ARGUS%20AI/src/argus_ai/db/repository.py#L39) in `src/argus_ai/db/repository.py` and [models.py](file:///D:/ARGUS%20AI/src/argus_ai/db/models.py)
- **Function**: Stores relational audit records across 7 tables (`events`, `agent_runs`, `findings`, `policy_decisions`, `enforcement_results`, `behavior_aggregates`, `policy_audit_logs`).
  - Uses SQLite in test mode for zero-dependency portability and PostgreSQL 16 in production.
  - **Zero Raw Content Invariant**: No raw payloads, decrypted text, or plaintext secrets are ever saved.
  - **Emergency JSONL Outage Fallback**: If the database is unreachable, records are appended to [data/emergency_audit_fallback.jsonl](file:///D:/ARGUS%20AI/data/emergency_audit_fallback.jsonl).

### 6. Policy Management System
- **Source**: [PolicyManager](file:///D:/ARGUS%20AI/src/argus_ai/policy/manager.py#L35) in `src/argus_ai/policy/manager.py`
- **Function**: Provides runtime policy versioning (`policy_version`), declarative conditions (`equals`, `in`, `contains`, `gte`), role-based authorization (`admin` vs `viewer`/`auditor`), hot-swap activation into the live orchestrator, and safe rollback workflows with immutable audit diffs.

### 7. Administrator Dashboard
- **Directory**: [frontend/](file:///D:/ARGUS%20AI/frontend/)
- **Function**: High-performance single page application built with React 19, TypeScript, Vite, and Tailwind CSS.
  - Displays real-time audit event telemetry, tripartite status badges, 5-stage agent execution matrices, and correlation IDs.
  - Features client-side defense-in-depth text masking (`SafeText`) to redact sensitive patterns before DOM rendering.
  - Read-only policy and system health status views.

### 8. Document Text Extractor
- **Source**: [DocumentExtractor](file:///D:/ARGUS%20AI/src/argus_ai/document/extractor.py#L42) in `src/argus_ai/document/extractor.py`
- **Function**: Extracts text from `.pdf` and `.docx` payloads inside an isolated subprocess with strict memory/CPU caps and defense against decompression bombs (10 MB expansion limit, 100:1 ratio limit).

### 9. Authorized TLS Feasibility Lab
- **Source**: [TLSLabConfig](file:///D:/ARGUS%20AI/src/argus_ai/proxy/tls_lab.py#L33) in `src/argus_ai/proxy/tls_lab.py`
- **Function**: Demonstrates authorized deep HTTPS inspection in a controlled environment using dedicated test clients (`httpx`), project-owned ephemeral test CA certificates, and opt-in client trust. Ordinary uninspected CONNECT tunnels remain honest `metadata_only`.

---

## 5. End-to-End Request Journey

When a client makes a request through ARGUS AI, this exact sequence occurs:

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant Proxy as mitmproxy Gateway (:8082)
    participant API as Analysis API (:8000)
    participant Orch as Analysis Orchestrator
    participant Agents as 7 Analysis Agents
    participant Engine as Deterministic Decision Engine
    participant DB as Audit Database
    participant Dest as Destination Simulator (:8080)
    participant UI as Administrator Dashboard (:5173)

    Client->>Proxy: HTTP POST request (e.g., body with data)
    Proxy->>Proxy: Check body size (capped at 1MB) & extract metadata
    Proxy->>API: POST /api/v1/analyze (event metadata + transient content)
    API->>Orch: Dispatch event to pipeline
    Orch->>Agents: Stage 1 (Parallel): Content, Destination, Behavior
    Agents-->>Orch: Structured findings emitted
    Orch->>Agents: Stage 2: Policy Evaluation (matches declarative rules)
    Orch->>Agents: Stage 3: Risk Assessment & Explanation
    Orch->>Agents: Stage 4: Optional LLM Analysis
    Orch->>Engine: Stage 5: Evaluate 7-Row Precedence Table
    Engine-->>Orch: Authoritative Policy Decision (ALLOW/BLOCK/WARN/ESCALATE)
    Orch->>DB: Persist audit event (redacted metadata only, zero raw content)
    Orch-->>API: Return AnalysisResponse
    API-->>Proxy: Return policy decision & headers
    alt Policy Decision == ALLOW / WARN
        Proxy->>Dest: Forward request upstream (with X-ARGUS-Warning if WARN)
        Dest->>Dest: Record SHA256 receipt in independent receipt log
        Dest-->>Proxy: 200 OK Response
        Proxy-->>Client: 200 OK Response
    else Policy Decision == BLOCK / ESCALATE
        Proxy-->>Client: 403 Forbidden ("Request blocked by policy")
        Note over Dest: Request NEVER reaches Destination Simulator
    end
    UI->>API: GET /api/v1/events
    API-->>UI: Return audit trail displaying decision vs observed enforcement
```

---

## 6. How to Run and Demonstrate the Project

### Prerequisites
1. **Python 3.11.7** with virtual environment `.venv` created and dependencies installed (`pip install -r requirements.txt`).
2. **Node.js 18+** with frontend dependencies installed (`cd frontend && npm install`).

---

### Step-by-Step Service Startup

Open **4 separate terminal windows** (PowerShell) in `d:\ARGUS AI`:

#### Terminal 1: Start Controlled Destination Simulator (Port 8080)
```powershell
.venv\Scripts\python -m uvicorn argus_ai.destination_simulator.app:create_app --factory --host 127.0.0.1 --port 8080 --log-level warning
```
*Health check:* Open `http://127.0.0.1:8080/destination/health` -> `{"status":"ok"}`

#### Terminal 2: Start Shared Analysis API (Port 8000)
```powershell
$env:ARGUS_DATABASE_URL="sqlite:///./data/argus_audit.db"
$env:ARGUS_API_KEY="argus-demo-secret-key-2026"
$env:ARGUS_ADMIN_KEY="argus-demo-admin-key-2026"
$env:ARGUS_ANALYSIS_API_PORT="8000"
.venv\Scripts\python -m uvicorn argus_ai.api.app:create_analysis_app --factory --host 127.0.0.1 --port 8000 --log-level warning
```
*Health check:* Open `http://127.0.0.1:8000/health` -> `{"status":"healthy"}`

#### Terminal 3: Start ARGUS Proxy Gateway (Port 8082)
```powershell
$env:ARGUS_API_KEY="argus-demo-secret-key-2026"
$env:ARGUS_PROXY_PORT="8082"
$env:ARGUS_ANALYSIS_API_PORT="8000"
$env:ARGUS_ANALYSIS_API_ENABLED="true"
$env:ARGUS_FAILURE_POLICY="fail_closed"
.venv\Scripts\mitmdump -s scripts/mitm_addon.py --listen-host 127.0.0.1 --listen-port 8082
```

#### Terminal 4: Start Administrator Dashboard (Port 5173)
```powershell
cd frontend
npm run dev
```
*Access UI:* Open `http://localhost:5173` in any web browser.

---

### Running the Live Demonstration Scenarios

In a **5th terminal**, run these commands to execute the demo scenarios:

#### Scenario 1: Clean Benign Request (Proven Forwarding)
Send a legitimate business request through the proxy:
```powershell
$Headers = @{
    "X-ARGUS-Request-ID" = "demo-safe-001"
    "Content-Type" = "application/json"
}
$Body = '{"project": "ARGUS AI", "notes": "Benign deployment checklist."}'
Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/synthetic" -Method Post -Proxy "http://127.0.0.1:8082" -Headers $Headers -Body $Body
```
**Expected Real Outcome**:
1. Proxy returns `200 OK` with echo payload.
2. Query destination receipt log:
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/receipts/demo-safe-001"
   ```
   *Receipt exists!* (`"status": "received"`)
3. Look at the Dashboard (`http://localhost:5173`):
   - Decision: `ALLOW` | Enforcement: `forwarded` | Inspection: `inspected`.

---

#### Scenario 2: Prohibited Synthetic Secret (Proven Blocking)
Send a synthetic credential leak through the proxy:
```powershell
$Headers = @{
    "X-ARGUS-Request-ID" = "demo-block-001"
    "Content-Type" = "application/json"
}
$Body = '{"auth": "Deploy config", "secret": "ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef"}'
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/synthetic" -Method Post -Proxy "http://127.0.0.1:8082" -Headers $Headers -Body $Body
} catch {
    $_.Exception.Response
}
```
**Expected Real Outcome**:
1. Proxy immediately terminates connection with `403 Forbidden` (`"policy_decision": "BLOCK"`).
2. Query destination receipt log to verify absence:
   ```powershell
   try {
       Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/receipts/demo-block-001"
   } catch {
       Write-Host "Proven Non-Receipt: 404 Not Found (Request never reached destination!)"
   }
   ```
3. Look at the Dashboard:
   - Decision: `BLOCK` | Enforcement: `blocked` | Matched Rule: `POL-MAND-SEC-001`.
   - The secret is displayed safely redacted as `ARGUS_TEST_KEY_...cdef`.

---

#### Scenario 3: Automated Single-Command Evaluation Benchmark
To demonstrate the full empirical evaluation suite across all 39 dataset samples, latency percentiles, and proxy overhead in a single run:
```powershell
.venv\Scripts\python scripts/run_evaluation.py
```
This prints the complete benchmark scorecard:
- **Detection Precision, Recall & F1**: `1.0 / 1.0 / 1.0`
- **Analysis Latency**: p50 = `0.94 ms`, p95 = `1.86 ms`
- **Proxy Gateway Overhead**: `+5.64 ms`
- **Enforcement Accuracy**: `100.0%`
- **Receipt Verification**: `100.0%`

---

#### Scenario 4: Running the Full Automated Regression Suite
To prove every single test passes across all 21 project phases:
```powershell
.venv\Scripts\pytest -q
```
**Actual Result**: `396 passed, 24 warnings in ~190s` (0 failures).

---

## 7. Document Index & Cross References

- [docs/blueprint.md](file:///D:/ARGUS%20AI/docs/blueprint.md): The authoritative source-of-truth blueprint.
- [docs/phase_status.md](file:///D:/ARGUS%20AI/docs/phase_status.md): Complete Phase 0–20 status tracker and 29-item Definition of Done audit.
- [docs/architecture.md](file:///D:/ARGUS%20AI/docs/architecture.md): Deep-dive system architecture diagrams and component specifications.
- [docs/data_flow.md](file:///D:/ARGUS%20AI/docs/data_flow.md): Step-by-step data flow diagrams and sequence interactions.
- [docs/evaluation.md](file:///D:/ARGUS%20AI/docs/evaluation.md): Full empirical evaluation report (`Report EVAL-89169D89`).
- [docs/demo_script.md](file:///D:/ARGUS%20AI/docs/demo_script.md): Scripted demonstration walkthroughs for evaluators.
- [docs/limitations.md](file:///D:/ARGUS%20AI/docs/limitations.md): Explicit boundaries and unsupported protocols across all phases.
