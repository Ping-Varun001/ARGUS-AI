# ARGUS AI — Environment Setup Guide

## 1. Runtime Requirements
- **Python Version**: **`3.11.x`** (Strictly required; verified on Python `3.11.7`).
  - *Rationale*: Chosen in Phase 1 (Decision **D1**) for complete compatibility with `mitmproxy` 10.x/11.x, `FastAPI`, `Pydantic v2`, and all pinned dependencies. Python 3.12+ has breaking changes with certain proxy hooks and wheels, while 3.10 lacks performance and typing enhancements.
- **Git**: `2.x+` (verified on `2.53.0.windows.1`).
- **Operating System**: Windows 11 / Linux (Ubuntu 22.04+) / macOS.
- **Node.js** *(Deferred to Phase 17 for frontend dashboard)*: `v20+` / `npm 10+`.

---

## 2. Step-by-Step Installation

### Step 1: Create Virtual Environment
Using Python 3.11:
```powershell
# Windows PowerShell
python -m venv .venv
```
```bash
# Linux / macOS
python3.11 -m venv .venv
```

### Step 2: Activate Virtual Environment
```powershell
# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# Note: If PowerShell blocks execution, allow it for the current process:
# Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```
```bash
# Linux / macOS
source .venv/bin/activate
```

### Step 3: Install Pinned Dependencies
Install pinned development and runtime dependencies, then install `argus_ai` in editable mode:
```bash
pip install --upgrade pip
pip install -r requirements-dev.txt
pip install -e .
```

### Step 4: Configure Local Environment
Copy the configuration template to `.env`:
```powershell
# Windows PowerShell
Copy-Item .env.example .env
```
```bash
# Linux / macOS
cp .env.example .env
```

---

## 3. Configuration Parameters (.env)

| Variable | Default Value | Description |
|---|---|---|
| `ARGUS_ENVIRONMENT` | `development` | Operating mode: `development`, `test`, `production`. |
| `ARGUS_LOG_LEVEL` | `INFO` | Logging threshold: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `ARGUS_PROXY_HOST` | `127.0.0.1` | Local network interface for the proxy gateway. |
| `ARGUS_PROXY_PORT` | `8080` | Port for the mitmproxy gateway. |
| `ARGUS_ANALYSIS_API_HOST` | `127.0.0.1` | Local network interface for the FastAPI analysis service. |
| `ARGUS_ANALYSIS_API_PORT` | `8000` | Port for the FastAPI analysis service. |
| `ARGUS_API_KEY` | `argus-dev-...` | Shared secret key for internal proxy-to-API authentication. |
| `ARGUS_ADMIN_API_KEY` | `argus-admin-...` | Static admin token for query/management endpoints. |
| `ARGUS_FAILURE_POLICY` | `fail_closed` | Proxy behavior if analysis service is unavailable (`fail_closed` or `fail_open`). |
| `ARGUS_REQUEST_ID_HEADER` | `X-ARGUS-Request-ID` | Header name for the correlation request ID. |
| `ARGUS_SESSION_ID_HEADER` | `X-ARGUS-Session-ID` | Header name for optional pseudonymous session ID. |
| `ARGUS_MAX_REQUEST_BODY_BYTES` | `1048576` (1MB) | Maximum payload size buffered for inspection. |
| `ARGUS_ANALYSIS_TIMEOUT_SECONDS`| `5.0` | Maximum time allowed for analysis request completion. |

---

## 4. Validating the Installation
Run the automated test suite and linter:
```bash
# Run all tests
pytest -v

# Run linter
ruff check .

# Check code formatting
```
Expected output: All 39 unit tests pass with 0 warnings or errors.

---

## 5. Running the Destination Simulator
To start the standalone Controlled Destination Simulator:
```bash
python scripts/run_destination.py --host 127.0.0.1 --port 8081
```
Endpoints exposed:
- `GET http://127.0.0.1:8081/health` (Health monitoring)
- `POST http://127.0.0.1:8081/destination/synthetic` (Accepts test requests with `X-ARGUS-Request-ID`)
- `GET http://127.0.0.1:8081/destination/receipts/{request_id}` (Independent receipt lookup)
- `POST http://127.0.0.1:8081/destination/reset` (Test-mode receipt cleanup)

---

## 6. Running the Analysis API Service
To start the standalone Analysis API service:
```bash
python scripts/run_api.py --host 127.0.0.1 --port 8000
```
Endpoints exposed:
- `GET http://127.0.0.1:8000/health` (Liveness probe)
- `GET http://127.0.0.1:8000/health/ready` (Readiness probe)
- `POST http://127.0.0.1:8000/api/v1/analyze` (Authenticated analysis endpoint; requires `X-ARGUS-API-Key` header)


