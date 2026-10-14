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
