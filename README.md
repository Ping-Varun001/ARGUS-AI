# ARGUS AI — Proxy Security Gateway & Multi-Agent Sensitive-Data Analysis Platform

> **Status**: In Development (Phase 1 — Repository and Development Foundation complete)  
> **Authoritative Specification**: [`docs/blueprint.md`](docs/blueprint.md)  
> **Coding Protocol**: [`AGENTS.md`](AGENTS.md)  
> **Phase Tracker & Decisions**: [`docs/phase_status.md`](docs/phase_status.md)

---

## 1. Project Overview
**ARGUS AI** is a research prototype for enterprise data protection and insider-risk detection. It observes supported network traffic routed through a configured security proxy (`mitmproxy`), determines whether request content is available for inspection, extracts and analyses inspectable prompts and supported document uploads (PDF/DOCX), evaluates deterministic policies, assembles multi-agent risk signals, and enforces deterministic network decisions (`ALLOW`, `WARN`, `BLOCK`, `ESCALATE`) backed by an auditable PostgreSQL store and an administrative dashboard.

---

## 2. Core Architecture
- **Proxy Security Gateway**: Built on `mitmproxy` + Python async lifecycle hooks. Intercepts traffic before forwarding.
- **Analysis Service**: FastAPI micro-service exposing typed Pydantic contracts for request classification and analysis.
- **Staged Multi-Agent Pipeline**:
  - *Stage 1*: Content Inspection, Destination Trust, and Behavior Risk agents (concurrent).
  - *Stage 2*: Policy Evaluation agent (evaluates mandatory deterministic rules).
  - *Stage 3*: Risk Assessment agent & Deterministic Decision Engine (sole final decision authority).
  - *Stage 4*: Explanation Agent (generates evidence-grounded justification post-decision).
- **Enforcement & Audit**: Local proxy enforcement verified against an independent destination simulator receipt log. Sanitized metadata and findings persisted to PostgreSQL.
- **Admin Dashboard**: React / TypeScript / Vite web UI for event auditing and policy administration.

---

## 3. Repository Layout
```text
ARGUS AI/
├── AGENTS.md                  # Mandatory operating protocol for coding agents
├── README.md                  # Project overview and quickstart
├── pyproject.toml             # Python build, pytest, and ruff configuration
├── requirements.txt           # Pinned runtime dependencies
├── requirements-dev.txt       # Pinned development & testing dependencies
├── .env.example               # Environment variable configuration template
├── .gitignore                 # Strict ignore rules (secrets, venvs, certs, logs)
├── docs/
│   ├── blueprint.md           # Authoritative blueprint copy
│   ├── project_charter.md     # Charter, mission, and definition of complete
│   ├── assumptions_and_risks.md # Technical limitations, privacy bounds, and risks
│   ├── phase_status.md        # Phase roadmap (0–20), tiers, and decisions D1–D10
│   ├── setup.md               # Complete reproducible setup guide
│   ├── testing.md             # Testing and code verification guide
│   └── limitations.md         # Phase limitations and unsupported features
├── src/
│   └── argus_ai/
│       ├── __init__.py        # Package initialization
│       ├── config.py          # Validated Pydantic settings & SecretStr masking
│       └── logging_config.py  # Safe logging & automated secret redaction
└── tests/
    ├── __init__.py            # Test suite package
    ├── conftest.py            # Global test fixtures
    └── unit/
        ├── test_config.py     # Configuration and secret masking tests
        └── test_logging.py    # Credential redaction and safe logging tests
```

---

## 4. Quickstart Setup

### Prerequisites
- **Python**: `3.11.x` (strictly required for `mitmproxy` 10/11 compatibility; tested on `3.11.7`)
- **Git**: `2.x+`
- **Node.js** (for Phase 17+ dashboard): `v20+` (tested on `v24.10.0`)

### Installation
```bash
# 1. Clone repository and navigate to root
cd "d:/ARGUS AI"

# 2. Create and activate a virtual environment
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

# 3. Install pinned dependencies in editable mode
pip install -r requirements-dev.txt
pip install -e .

# 4. Configure local environment variables
cp .env.example .env
```

---

## 5. Verification Commands
```bash
# Run full test suite with pytest
pytest -v

# Run lint and formatting check with Ruff
ruff check .
ruff format --check .
```

---

## 6. Security Invariants
- **Transient In-Memory Content**: Inspected payload text exists in memory only for the duration of the analysis call; never written to persistent logs, error stack traces, database rows, or UI payloads.
- **Automatic Credential Redaction**: All tokens, bearer authorizations, cookies, and secret values are masked automatically by `src/argus_ai/logging_config.py`.
- **Secret-Free Repository**: No live secrets, `.env` files, or TLS private keys may ever be committed.
- **Offline Automated Tests**: Core tests run offline without external network or LLM API calls.
