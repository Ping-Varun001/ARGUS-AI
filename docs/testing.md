# ARGUS AI — Testing and Verification Guide

## 1. Testing Philosophy and Security Invariants
- **100% Offline Testing**: Unit, API, integration, and security tests run entirely offline with mock providers. No external LLMs, remote APIs, or live internet connections are permitted during automated test runs.
- **Strict Evidence Standards**: Real commands must be executed and their real terminal outputs reported. Test passes or metrics must never be invented.
- **Secret Redaction by Design**: Tests explicitly verify that credentials, bearer tokens, API keys, passwords, and cookies are masked across object representations (`repr`), string conversions (`str`), and logger streams.
- **Environment Isolation**: The shared fixture `reset_environment_and_caches` in `tests/conftest.py` clears cached settings (`get_settings.cache_clear()`) and resets the correlation context before and after each test case.

---

## 2. Test Execution Commands

### Running the Full Test Suite
```bash
pytest -v
```

### Running Specific Test Categories
```bash
# Run unit tests only
pytest -v -m unit

# Run security and secret-redaction tests only
pytest -v -m security

# Run a specific test module
pytest -v tests/unit/test_config.py
pytest -v tests/unit/test_logging.py
```

### Code Quality and Linting
```bash
# Check code with Ruff
ruff check .

# Automatically apply safe fixes
ruff check --fix .

# Verify formatting without modifying files
ruff format --check .

# Apply formatting
ruff format .
```

---

## 3. Test Suites Added in Phase 1

### A. Configuration Validation (`tests/unit/test_config.py`)
- `test_default_settings`: Asserts default values for ports, timeouts, body sizes, failure policy, and log level.
- `test_environment_variable_override`: Asserts environment variables prefixed with `ARGUS_` override defaults cleanly.
- `test_secret_redaction_in_repr_and_str`: Asserts `api_key` and `admin_api_key` are masked in `str()`, `repr()`, and `repr(settings)`. Plaintext is accessible only via `get_secret_value()`.
- `test_invalid_ports`: Asserts ports `< 1` or `> 65535` raise `ValidationError`.
- `test_invalid_body_bytes`: Asserts non-positive body byte limits raise `ValidationError`.
- `test_invalid_timeout`: Asserts non-positive timeouts raise `ValidationError`.
- `test_invalid_failure_policy`: Asserts invalid failure policy strings raise `ValidationError`.
- `test_empty_api_key`: Asserts empty API keys raise `ValidationError`.
- `test_get_settings_cached`: Asserts `get_settings()` returns a cached singleton.

### B. Logging and Redaction (`tests/unit/test_logging.py`)
- `test_redact_bearer_token`: Verifies Bearer tokens in headers/messages are replaced with `[REDACTED]`.
- `test_redact_basic_auth`: Verifies Base64 Basic auth credentials are replaced with `[REDACTED]`.
- `test_redact_cookie`: Verifies session cookies in headers/messages are replaced with `[REDACTED]`.
- `test_redact_api_key_and_password`: Verifies key-value secrets (`api_key=...`, `password=...`) are masked.
- `test_redact_common_token_prefixes`: Verifies standard API tokens (`sk-...`, `ghp_...`) are masked.
- `test_non_sensitive_text_remains_unchanged`: Verifies non-sensitive operational log lines are preserved without corruption.
- `test_redaction_filter_in_logger`: Verifies `RedactionFilter` attached to a `logging.Logger` stream handler intercepts and sanitizes log lines in real time.
- `test_request_id_filter_context`: Verifies `RequestIdFilter` injects correlation request ID from `ContextVar`, defaulting to `"-"` when unset.
- `test_configure_logging_integration`: Verifies root and `argus_ai` loggers initialize cleanly with UTC formatter and stream handler.

### C. Destination Simulator & Enforcement Proof (`tests/unit/test_destination_simulator.py`)
- `test_health_check`: Asserts destination health endpoint returns 200 and healthy status.
- `test_direct_receipt_success`: Asserts synthetic request with `X-ARGUS-Request-ID` is stored with SHA256 and retrievable via lookup.
- `test_missing_request_id_returns_400`: Asserts request lacking the header is rejected with HTTP 400.
- `test_lookup_unknown_id_returns_404`: Asserts querying an unknown request ID returns HTTP 404.
- `test_raw_payload_not_stored`: Asserts raw sensitive body text never appears in receipt models, repr, or strings (only SHA256 and size exist).
- `test_sensitive_headers_redacted_in_receipt`: Asserts Authorization, Cookie, and API tokens in incoming headers are scrubbed before storage.
- `test_duplicate_request_id_updates_receipt`: Asserts repeated request IDs update stored records cleanly.
- `test_reset_store_permitted_in_test_mode`: Asserts store reset succeeds when test mode is enabled.
- `test_reset_store_forbidden_outside_test_mode`: Asserts store reset returns HTTP 403 Forbidden outside test mode.
- `test_positive_control_confirmed_absent`: Asserts `verify_absence_with_positive_control()` returns `CONFIRMED_ABSENT` after positive control ping arrives and settle polling elapses.
- `test_positive_control_detects_received_request`: Asserts helper returns `RECEIVED` if target request arrived at destination.
- `test_positive_control_inconclusive_when_destination_dead`: Asserts helper returns `INCONCLUSIVE` (never `CONFIRMED_ABSENT`) when destination is unreachable or down.

---

## 4. Distinguishing Tested vs Untested Commands
| Command / Capability | Status in Phase 2 | Notes |
|---|---|---|
| `pytest -v` (Unit tests) | **Executed & Passing** (30/30) | Tests config, safe logging, destination simulator, and positive control. |
| `ruff check .` (Linter) | **Executed & Passing** (0 errors) | Enforces PEP 8, import sorting, and bugbear rules. |
| `python scripts/run_destination.py` | **Available** | Runs standalone destination simulator on `127.0.0.1:8081`. |
| `mitmproxy` proxy commands | **Untested (Deferred)** | Proxy adapter implementation begins in Phase 10. |
| `fastapi` analysis API | **Untested (Deferred)** | Core Analysis API endpoints implementation begins in Phase 3. |
| `psql` / database migrations | **Untested (Deferred)** | Audit database implementation begins in Phase 14. |
| Frontend `npm run dev` | **Untested (Deferred)** | Dashboard implementation begins in Phase 17. |

