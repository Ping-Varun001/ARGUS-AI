# ARGUS AI — Final Demonstration Script (Phase 20)

This document provides exact, reproducible terminal commands for demonstrating **ARGUS AI** across all 5 core demonstration scenarios defined in Section 15 of `docs/blueprint.md`.

> [!NOTE]
> All commands assume the root directory is `d:\ARGUS AI` and Python virtual environment `.venv` is activated. Use PowerShell or Command Prompt on Windows.

---

## 1. System Preparation and Startup

### Step 1: Initialize Database Migrations
```powershell
.venv\Scripts\python -m alembic upgrade head
```

### Step 2: Start the Controlled Destination Simulator
Runs an independent HTTP echo service with an isolated in-memory receipt store on port `8080`:
```powershell
.venv\Scripts\python -m uvicorn argus_ai.destination_simulator.app:create_app --factory --host 127.0.0.1 --port 8080 --log-level warning
```
*Verify readiness:* `curl http://127.0.0.1:8080/destination/health`

### Step 3: Start the Analysis API Service
Runs the FastAPI analysis engine and audit persistence service on port `8000`. Use SQLite for a zero-dependency offline local setup, or PostgreSQL if running locally:
```powershell
$env:ARGUS_DATABASE_URL="sqlite:///./data/argus_audit.db"
$env:ARGUS_API_KEY="argus-demo-secret-key-2026"
$env:ARGUS_ANALYSIS_API_PORT="8000"
.venv\Scripts\python -m uvicorn argus_ai.api.app:create_analysis_app --factory --host 127.0.0.1 --port 8000 --log-level warning
```
*Verify readiness:* `curl http://127.0.0.1:8000/health`

### Step 4: Start the ARGUS Proxy Gateway
Runs `mitmproxy` with the `ArgusProxyAdapter` addon on port `8082`:
```powershell
$env:ARGUS_API_KEY="argus-demo-secret-key-2026"
$env:ARGUS_PROXY_PORT="8082"
$env:ARGUS_ANALYSIS_API_PORT="8000"
$env:ARGUS_ANALYSIS_API_ENABLED="true"
$env:ARGUS_FAILURE_POLICY="fail_closed"
.venv\Scripts\mitmdump -s scripts/mitm_addon.py --listen-host 127.0.0.1 --listen-port 8082
```

### Step 5: Start the Administrator Dashboard
```powershell
cd frontend
npm run dev
```
*Dashboard opens at:* `http://localhost:5173`

---

## 2. Demonstration Scenarios

### Demo A — Safe Request (Forwarding with Destination Receipt Proof)
**Objective:** Send a clean, benign business request through the proxy gateway; prove it receives an `ALLOW` decision, is forwarded to the destination, and appears in the independent receipt log.

1. **Send Benign Request through Proxy:**
   ```powershell
   $Headers = @{
       "X-ARGUS-Request-ID" = "demo-safe-001"
       "Content-Type" = "application/json"
   }
   $Body = '{"customer": "Acme Corp", "request": "Quarterly hardware delivery status update."}'
   Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/synthetic" -Method Post -Proxy "http://127.0.0.1:8082" -Headers $Headers -Body $Body
   ```

2. **Expected Proxy Outcome:**
   - HTTP Status: `200 OK`
   - Response Payload: Echo from Destination Simulator.

3. **Verify Destination Receipt Log:**
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/receipts/demo-safe-001"
   ```
   *Expected Output:*
   ```json
   {
     "receipt_id": "rcpt-demo-safe-001",
     "request_id": "demo-safe-001",
     "status": "received",
     "timestamp": "..."
   }
   ```

4. **Verify Audit Record in Dashboard:**
   - Navigate to `http://localhost:5173`.
   - Locate correlation ID `demo-safe-001`.
   - Decision: `ALLOW` | Inspection Status: `inspected` | Enforcement Status: `forwarded`.

---

### Demo B — Prohibited Request (Mandatory Block with Confirmed Absence)
**Objective:** Send a synthetic API credential through the proxy; prove the proxy intercepts and terminates the connection with `403 Forbidden`, and prove absence in the destination receipt log.

1. **Send Prohibited Secret through Proxy:**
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

2. **Expected Proxy Outcome:**
   - HTTP Status: `403 Forbidden`
   - Response Body:
     ```json
     {
       "error": "Forbidden",
       "detail": "Request blocked by policy.",
       "policy_decision": "BLOCK",
       "rule_ids": ["POL-MAND-SEC-001"],
       "correlation_id": "demo-block-001"
     }
     ```

3. **Enforcement Proof Standard — Verify Independent Absence:**
   Query destination simulator to verify non-receipt:
   ```powershell
   try {
       Invoke-RestMethod -Uri "http://127.0.0.1:8080/destination/receipts/demo-block-001"
   } catch {
       Write-Host "Confirmed Absent: Receipt does not exist in destination log (404 Not Found)."
   }
   ```

4. **Verify Audit Record in Dashboard:**
   - Locate correlation ID `demo-block-001`.
   - Decision: `BLOCK` | Enforcement: `blocked` | Matched Rule: `POL-MAND-SEC-001`.
   - Sensitive Key Redaction: `ARGUS_TEST_KEY_...cdef` (raw key is NOT displayed).

---

### Demo C — Agent Outage and Graceful Fallback
**Objective:** Simulate an outage or timeout of the optional LLM provider; prove deterministic rules still execute and fail-closed / fail-open safety defaults apply.

1. **Simulate Outage via Analysis API:**
   ```powershell
   $Headers = @{
       "X-ARGUS-API-Key" = "argus-demo-secret-key-2026"
       "Content-Type" = "application/json"
   }
   $Body = @{
       destination_host = "api.internal"
       inspection_status = "inspected"
       inspectable_content = "Normal query with simulated LLM outage"
   } | ConvertTo-Json
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/analyze" -Method Post -Headers $Headers -Body $Body
   ```

2. **Expected Behavior:**
   - Pipeline completes with `analysis_complete: false` or records `llm_assisted_agent` status `failed` / `timed_out` / `skipped`.
   - Final Policy Decision: `ALLOW` (for clean prose) or `BLOCK` (if mandatory secret present).
   - Reason Code: `AGENT_FAILURE_ISOLATED` or `PROVIDER_UNAVAILABLE`.
   - No crash or unhandled exception.

---

### Demo D — Uninspectable Traffic (Tripartite Honesty)
**Objective:** Pass an unsupported or metadata-only flow; prove ARGUS AI records honest inspection status and never claims the body was scanned.

1. **Send Metadata-Only Request:**
   ```powershell
   $Headers = @{
       "X-ARGUS-API-Key" = "argus-demo-secret-key-2026"
       "Content-Type" = "application/json"
   }
   $Body = @{
       destination_host = "unsupported.streaming.video.com"
       inspection_status = "unsupported_protocol"
       inspectable_content = $null
   } | ConvertTo-Json
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/analyze" -Method Post -Headers $Headers -Body $Body
   ```

2. **Expected Behavior:**
   - `inspection_status`: `unsupported_protocol`
   - `reason_codes`: `["UNSUPPORTED_PROTOCOL_PASSTHROUGH"]`
   - `policy_decision`: Evaluated strictly against destination trust rules; body content is explicitly noted as uninspected.

---

### Demo E — Document Inspection and Decompression Bomb Defense
**Objective:** Inspect a PDF document payload containing a test credential; verify text extraction, detection, and rejection of oversized bombs.

1. **Execute Document Extraction Benchmark:**
   ```powershell
   .venv\Scripts\python -c "from argus_ai.evaluation.runner import EvaluationRunner; r = EvaluationRunner(); print(r.measure_document_extraction())"
   ```

2. **Expected Output:**
   ```
   pdf_tested=1 pdf_succeeded=1 pdf_success_rate_pct=100.0 docx_tested=1 docx_succeeded=1 docx_success_rate_pct=100.0 bomb_caps_tested=1 bomb_caps_enforced=1
   ```
   *Proves standard PDF and DOCX extraction succeeds, while decompression bombs exceeding 10MB are blocked before XML parsing.*

---

## 3. Automated Benchmark CLI Demonstration
To reproduce the entire Phase 20 benchmark in a single command:
```powershell
.venv\Scripts\python scripts/run_evaluation.py
```
This runs detection evaluation across 39 items, measures latency percentiles, calculates proxy overhead, tests destination receipts, validates document defenses, and saves the JSON report to `data/evaluation/latest_evaluation_report.json`.
