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

---

## 7. Running the Proxy Gateway and Test Client Proxy Configuration

### 7.1 Running the Standalone Proxy Gateway
To start the mitmproxy gateway adapter:
```bash
python scripts/run_proxy.py --host 127.0.0.1 --port 8080 --log-level INFO
```

### 7.2 Explicit Test Client Proxy Configuration
All test clients must explicitly configure proxy routing to direct traffic through the gateway:
- **Python (httpx)**:
  ```python
  import httpx
  client = httpx.Client(proxy="http://127.0.0.1:8080", timeout=5.0)
  resp = client.post("http://127.0.0.1:8081/destination/synthetic", headers={"X-ARGUS-Request-ID": "req-001"})
  ```
- **cURL**:
  ```bash
  curl -x http://127.0.0.1:8080 -H "X-ARGUS-Request-ID: req-001" http://127.0.0.1:8081/destination/synthetic
  ```
- **Environment Variables**:
  ```bash
  export HTTP_PROXY="http://127.0.0.1:8080"
  export NO_PROXY=""  # Critical: Prevents clients from bypassing localhost
  ```

### 7.3 Localhost Bypass Pitfall and Bypass Detection
Standard HTTP libraries and web browsers frequently bypass configured proxies when addressing `localhost` or `127.0.0.1`.
- **Detection Standard**: A test request is proven to have transited the gateway **only** when its `X-ARGUS-Request-ID` appears in both the independent destination receipt log AND the proxy gateway's seen correlation IDs (`seen_request_ids` / proxy logs).
- **Scope Restriction**: The gateway binds strictly to `127.0.0.1` and intercepts only configured destination hosts (`intercept_hosts`). Unrelated machine traffic is not intercepted.

### 7.4 TLS Certificate Requirements and Limitations
- **HTTP Traffic**: Operates without TLS certificates.
- **HTTPS Interception**: mitmproxy dynamically signs certificates using its local CA located at `~/.mitmproxy/mitmproxy-ca-cert.pem`. For HTTPS testing, clients must configure CA trust:
  ```python
  client = httpx.Client(proxy="http://127.0.0.1:8080", verify="~/.mitmproxy/mitmproxy-ca-cert.pem")
  ```
- **Limitations**: In Phase 10, deep HTTPS body inspection is not claimed. Certificate pinning cannot be bypassed, and HTTP/3 (QUIC) is unsupported.

---

## 8. Audit Database Setup & Management (Phase 14)

### 8.1 Local PostgreSQL with Docker Compose
A standalone PostgreSQL 16 service is configured in `docker-compose.yml`:
```bash
# Start PostgreSQL container in background
docker compose up -d postgres

# Check container status and health
docker compose ps
```
The database listens on `localhost:5432` with:
- Database: `argus_audit`
- User: `argus`
- Password: `argus_secure_password`
- Connection URL: `postgresql://argus:argus_secure_password@localhost:5432/argus_audit`

### 8.2 Database Migrations (Alembic)
Apply or inspect database migrations:
```bash
# Run all pending migrations to head
alembic upgrade head

# Roll back the most recent migration
alembic downgrade -1

# View migration history
alembic history --verbose
```

### 8.3 Zero-Dependency Test Mode
In automated tests (`ARGUS_ENVIRONMENT=test`), the database layer automatically defaults to an isolated, self-contained SQLite database (`sqlite:///./data/test_audit.db`) with foreign key enforcement enabled. No running Docker daemon or external PostgreSQL service is required for running the test suite.

### 8.4 Event Query API & Admin Authentication (Owner Decisions D7, D8, D9)
- **Admin Header (D9)**: `X-ARGUS-Admin-Key` (configured via `ARGUS_ADMIN_KEY`).
- **Query Events**: `GET /api/v1/events?page=1&page_size=20&decision=BLOCK`
- **View Event Details**: `GET /api/v1/events/{event_id}`
- **Purge Expired Records (D7)**: `POST /api/v1/admin/purge?retention_days=30`
- **Test Database Reset (D7)**: `POST /api/v1/admin/reset` (enabled only in test mode)
- **Emergency Fallback Log (D8)**: If database writes fail, events are appended to `data/emergency_audit_fallback.jsonl`.
- **Import Legacy Logs**: `POST /api/v1/admin/import-enforcement-log`



