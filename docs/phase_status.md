# ARGUS AI — Phase Status Tracker and Decisions Register

## 1. Project Overview and Timeline Milestones
- **Current Phase**: Phase 20 — Evaluation, Hardening, and Project Freeze
- **Current Status**: Complete (Awaiting Final Owner Review)
- **Repository Branch**: `phase-20-evaluation-freeze`
- **Baseline LOC**: ~18,500 LOC
- **Feature-Freeze Date**: 2026-10-17 (Completed)
- **Final Evaluation & Demo Date**: 2026-10-17 (Completed)

---

## 2. Priority Tiers and Cut Line Strategy
To guarantee a demonstrable, rigorously verified final-year project prototype, the 21 phases are organized into three tiers:
- **Tier 1 (Core Demo Baseline)**: Phases 0–12, 14, 17 (minimal event list/detail), 20. Required for a credible final demonstration (Demos A, B, D).
- **Tier 2 (Strongly Recommended)**: Phases 13 (PDF/DOCX extraction), 15 (behavior risk), 18 (policy management UI/audit).
- **Tier 3 (Stretch / Exploratory)**: Phases 16 (live LLM provider adapter), 19 (authorized TLS-inspection feasibility lab).

*Rule*: No Tier 2 or Tier 3 phase may be started until all Tier 1 gates are satisfied and the Project Owner explicitly approves moving beyond the cut line.

---

## 3. Phase Status Table

| Phase | Name | Tier | Dependencies | Target Date | Status | Exit Gate Summary |
|---|---|---|---|---|---|---|
| **0** | **Workspace Audit and Charter** | Tier 1 | None | 2026-10-15 | **Complete** | Baseline inspected; charter, risks, tracker, blueprint copy, AGENTS.md created; 0 LOC app code. |
| **1** | **Repository & Dev Foundation** | Tier 1 | Phase 0 | 2026-10-17 | **Complete** | Clean setup follows README; 18/18 tests pass; secrets ignored & redacted; D1 resolved (Python 3.11.7); 0 later-phase features. |
| **2** | **Controlled Destination & Receipt Log** | Tier 1 | Phase 1 | 2026-10-19 | **Complete** | Independent destination simulator operational; receipts store SHA256 only; reset test-only protected; positive control absence helper verified (30/30 tests pass). |
| **3** | **Schemas and Analysis API** | Tier 1 | Phase 1 | 2026-10-21 | **Complete** | Pydantic contracts stable & tested; tripartite enums fixed; transient content privacy verified (absent in repr/dump/JSON/DB); auth enforced on /api/v1/analyze; placeholder clearly marked (39/39 tests pass). |
| **4** | **Detector Library & Policy Config** | Tier 1 | Phase 3 | 2026-10-23 | **Complete** | Deterministic regex/pattern detectors; linear-time ReDoS tests; complete 32-entry D2 matrix & D3 failure policy; frozen held-out split created (54/54 tests pass). |
| **5** | **Content Inspection Agent** | Tier 1 | Phase 4 | 2026-10-25 | **Complete** | Content Agent returns structured findings; redaction works; bounded execution & timeout tests pass; unavailable content marked skipped (71/71 tests pass). |
| **6** | **Destination Trust & Policy Agents** | Tier 1 | Phases 4, 5 | 2026-10-27 | **Complete** | Both agents satisfy common contract; safe host normalization & lookalike resistance verified; rule precedence & visible invalid config failures tested (93/93 tests pass). |
| **7** | **Risk Assessment & Explanation Agents** | Tier 1 | Phase 6 | 2026-10-29 | **Complete** | Rubric defined in docs/risk_rubric.md (D4 resolved); reproducible 0–100 scores; grounded explanations citing actual rules; secrets redacted; mandatory policy authoritative even at low score (108/108 tests pass). |
| **8** | **Orchestrator & Deterministic Decision Engine** | Tier 1 | Phase 7 | 2026-10-31 | **Complete** | 5-stage pipeline; fixed 7-agent registry; worker thread timeout enforcement; Decision Precedence Table (Rows 1–7) table-driven tested; mandatory policy cannot be overridden (140/140 tests pass). |
| **9** | **Analysis API End-to-End Tests** | Tier 1 | Phase 8 | 2026-11-02 | **Complete** | Live detectors, agents, orchestrator, and decision engine wired to `/api/v1/analyze`; Phase 3 placeholder removed; 15 synthetic scenario categories verified; zero raw content leaks (159/159 tests pass). |
| **10** | **Minimal mitmproxy Adapter** | Tier 1 | Phases 2, 9 | 2026-11-04 | **Complete** | Thin mitmproxy adapter with async hooks; safe forwarding verified via independent destination receipts; correlation logs verified; bypass detection tested; clean start/stop (173/173 tests pass). |
| **11** | **Proxy Enforcement & Failure Policy** | Tier 1 | Phase 10 | 2026-11-06 | **Complete** | Proven block/escalate via destination non-receipt + positive control; WARN forwarded_with_warning; fail-closed/open explicit; interim JSONL enforcement log operational (205/205 tests pass). |
| **12** | **Inspection Status & Request Handling** | Tier 1 | Phase 11 | 2026-11-08 | **Complete** | All 8 tripartite inspection statuses classified; streaming decompression with hard byte and bomb expansion caps; CONNECT metadata-only verified; D2 matrix verified; docs/supported_traffic.md written (242/242 tests pass). |
| **13** | **PDF and DOCX Inspection** | Tier 2 | Phase 12 | 2026-11-10 | **Complete** | Supported documents reach deterministic inspection within limits and are enforced via real proxy path with destination receipts; isolated subprocess parsing; zip bomb defense; unsupported cases explicit (272/272 tests pass). |
| **14** | **Audit Database & Event Query API** | Tier 1 | Phase 12 | 2026-11-12 | **Complete** | PostgreSQL/SQLAlchemy 2.x schema & repeatable Alembic migrations; 7 audit tables; tripartite status separation; zero raw content stored; UTC timestamps; D7 retention purge & test reset; D8 visible DB write failure with emergency fallback; D9 X-ARGUS-Admin-Key auth; validated & injection-protected query API; 5-way linked correlation verified across proxy log, analysis result, enforcement record, destination receipt, and database rows (293/293 tests pass). |
| **15** | **Behavior / Insider-Risk Agent** | Tier 2 | Phase 14 | 2026-11-14 | **Complete** | Authorized pseudonymous session ID validation & strict PII rejection; deterministic agent evaluates 4 blueprint signals over sliding window; behavior_aggregates table added via repeatable migration; 30.0 risk score contribution cap enforced; admin audit logging on user history query; synthetic calibration & held-out datasets verified with zero false positives on normal traffic (316/316 tests pass). |
| **16** | **Optional LLM Provider & AI Capabilities** | Tier 3 | Phase 8 | 2026-11-16 | **Complete** | Vendor-independent provider interface; mock provider for offline tests; supplemental semantic classification signal; optional explanation paraphrase; strict prompt injection defense & schema validation; zero external network calls in automated tests; comparative evaluation documented (352/352 tests pass). |
| **17** | **Administrator Dashboard** | Tier 1 | Phase 14 | 2026-11-17 | **Complete** | React 19 + TypeScript + Vite + Tailwind CSS dashboard reading real event API; zero secrets in bundle; displays actual stored values (UTC timestamps, destination, inspection status, pseudonymous session ID, 5-stage agent status matrix with failed/timed_out/skipped, matched rule IDs, risk score/level, authority decision vs observed enforcement visually distinct, correlation ID); defense-in-depth safe text sanitization; approved read-only policy rules and system status pages; 20/20 frontend tests pass, 354/354 backend tests pass. |
| **18** | **Policy Management & Admin Safety** | Tier 2 | Phase 17 | 2026-11-18 | **Complete** | Extended Phase 4 policy schema with versioning (policy_version, alphanumeric rule IDs, created_by, is_active); declarative condition operators only (equals, in, contains, gte); dynamic code execution patterns strictly rejected; mandatory safeguards enforced (synthetic secret block, prohibited destination block, matrix prohibited=BLOCK, self-lockout prevention on loopback, fail-closed outage safety); server-side multi-role authorization (admin for mutations, viewer/auditor for read-only); explicit activation workflow with hot-swap into live orchestrator; safe rollback workflow; immutable audit logging (policy_audit_logs with safe diff and mandatory reason); 20/20 Phase 18 tests pass (10 unit, 10 integration), 374/374 full test suite pass. |
| **19** | **Authorized TLS-Inspection Feasibility Lab** | Tier 3 | Phase 12 | 2026-11-19 | **Complete** | Dedicated test client (httpx) with project-owned ephemeral test CA (mitmproxy.certs.CertStore) & local HTTPS destination; opt-in trust with explicit install/removal/teardown; zero CA keys in Git; body visibility verified for inspected TLS; safe forwarding + destination receipts proven; synthetic secret blocking + destination non-receipt proven; untrusted client TLS error, upstream failure (502), ordinary CONNECT metadata-only, and CA removal tested; strict pinning & HTTP/3 limitations documented; 11/11 Phase 19 tests pass, 385/385 full suite pass. |
| **20** | **Evaluation, Hardening & Project Freeze** | Tier 1 | All Tier 1 | 2026-11-20 | **Complete** | Full regression test suite (396/396 tests pass); empirical benchmark report EVAL-89169D89 (F1 1.0, latency p50 0.94ms, proxy overhead +5.64ms, receipt verification 100%, coverage 20%/80%); hardening checks verified; demo scripts verified with authentic IDs; repo frozen (Awaiting Final Owner Review). |

---

## 4. Owner Decisions Register (D1 – D10)

| Decision ID | Topic | When Needed | Proposed Value / Options | Current Answer / Status |
|---|---|---|---|---|
| **D1** | **Python Version** (mitmproxy-compatible) | Phase 1 | Python 3.11.7 (detected on system, fully supported by mitmproxy 10.x/11.x and dependencies) | **Resolved: Python 3.11.7** (mitmproxy 10/11 compatible, all pinned dependencies verified) |
| **D2** | **Inspection Policy** (decision per `inspection_status` x destination class) | Before Phase 4 completes | Balanced Security Matrix (D2-Balanced): Approved -> ALLOW (WARN on body_too_large/extraction_failed); Restricted -> WARN/ESCALATE; Unknown -> ESCALATE (BLOCK on body_too_large/extraction_failed); Prohibited -> BLOCK. Every status mapped; analysis_unavailable defers to D3. | **Resolved: Balanced Security Matrix (Option 1 confirmed by Owner)** |
| **D3** | **Failure Policy** for incomplete analysis / API outage | Phase 4 config, used Phase 8/11 | Security test default: Fail-Closed (BLOCK/ESCALATE); configurable in production via `FAILURE_POLICY` (fail-closed vs fail-open). Incomplete agent analysis escalates or defers to conservative failure policy. | **Resolved: Configurable with Test Fail-Closed Default (Option 1 confirmed by Owner)** |
| **D4** | **Risk Rubric** (0-100 weights, level cutoffs) & WARN/ESCALATE thresholds | Phase 7 (before coding) | Propose: 0–39 LOW, 40–69 MEDIUM (WARN), 70–89 HIGH (ESCALATE), 90–100 CRITICAL (score alone never causes BLOCK; BLOCK requires mandatory policy rule). | **Resolved: 0–100 Additive Rubric documented in docs/risk_rubric.md (LOW 0–39, MEDIUM 40–69, HIGH 70–89, CRITICAL 90–100; Score alone never causes BLOCK)** |
| **D5** | **WARN / ESCALATE Enforcement Defaults** | Before Phase 11 coding | Blueprint recommendation: <br>- `WARN`: forward to destination + flag in audit + add `X-ARGUS-Warning` header (`forwarded_with_warning`).<br>- `ESCALATE`: hold / do not forward + return "held for review" response (`escalated`). | **Resolved: Confirmed Blueprint Defaults (WARN = forwarded_with_warning; ESCALATE = held, not forwarded, status escalated per confirmed D5)** |
| **D6** | **Header Names** (Request ID & pseudonymous session) | Phase 2 (ID), Phase 11 (session) | Request ID: `X-ARGUS-Request-ID`; Session ID: `X-ARGUS-Session-ID`. | **Resolved: Request ID is 'X-ARGUS-Request-ID'; Session ID is 'X-ARGUS-Session-ID'** |
| **D7** | **Retention Period / Deletion Rule** for synthetic test data | Phase 14 | Test run database reset endpoint (`/api/v1/admin/reset`) enabled only in `ENVIRONMENT=test`; 30-day retention default in non-test mode; retention purge utility. | **Resolved: Test reset endpoint (/api/v1/admin/reset) active in test mode, plus 30-day default retention purge utility (purge_expired_records(days=30))** |
| **D8** | **Behavior on Audit Database Write Failure** | Phase 14 | Visible failure with emergency fallback: Log error, record failure status in response/metrics, and append to emergency fallback log (`data/emergency_audit_fallback.jsonl`); never silently swallow. | **Resolved: Visible failure with emergency fallback: Log error, record failure status in response/metrics, and append to emergency fallback log (data/emergency_audit_fallback.jsonl); never silently swallow** |
| **D9** | **Admin Authentication Approach** | Phase 14 / Phase 17 | Dedicated Admin API Key via `X-ARGUS-Admin-Key` header loaded from configuration/environment (`ARGUS_ADMIN_KEY`). | **Resolved: Dedicated Admin API Key via X-ARGUS-Admin-Key header loaded from configuration/environment (ARGUS_ADMIN_KEY). Phase 18 adds X-ARGUS-Admin-Role (admin for mutations, viewer/auditor for read-only).** |
| **D10** | **Tier 2 / Tier 3 Approvals** | Before each phase (13, 15, 18 / 16, 19) | Explicit Owner authorization required before crossing the Tier 1 cut line. | **Resolved: Project Owner explicitly approved Tier 2 Phase 13 (PDF/DOCX), Tier 2 Phase 15 (Behavior Agent), Tier 3 Phase 16 (LLM Provider), Tier 2 Phase 18 (Policy Management), and Tier 3 Phase 19 (Authorized TLS-Inspection Feasibility Lab with ephemeral test CA, opt-in client trust, and local destination simulator) to proceed.** |

---

## 5. Phase Document Ownership Tracker

| Document | Owning Phase | Status |
|---|---|---|
| `docs/project_charter.md` | Phase 0 | Created (Phase 0) |
| `docs/assumptions_and_risks.md` | Phase 0 | Created (Phase 0) |
| `docs/phase_status.md` | Phase 0 | Created (Phase 0, Updated Phase 20) |
| `docs/blueprint.md` | Phase 0 | Created (Phase 0, verbatim copy verified) |
| `docs/setup.md` | Phase 1 | Created (Phase 1) |
| `docs/testing.md` | Phase 1 | Created (Phase 1, Updated Phase 20) |
| `docs/architecture.md` | Phase 3 | Created (Phase 3, Updated Phase 20) |
| `docs/data_flow.md` | Phase 3 | Created (Phase 3, Updated Phase 20) |
| `docs/threat_model.md` | Phase 4 | Created (Phase 4) |
| `docs/policies.md` | Phase 4 (extended Phase 18) | Created (Phase 4) |
| `docs/risk_rubric.md` | Phase 7 | Created (Phase 7) |
| `docs/supported_traffic.md` | Phase 12 (extended Phases 13, 19) | Created (Phase 12) |
| `docs/limitations.md` | Continuous (all phases append) | Created (Phase 1, Updated Phase 20) |
| `docs/ai_evaluation_comparison.md` | Phase 16 | Created (Phase 16) |
| `docs/evaluation.md` | Phase 20 | Created (Phase 20) |
| `docs/demo_script.md` | Phase 20 | Created (Phase 20) |

---

## 6. Definition of Done Audit (All 29 Criteria Verified Against Real Evidence)

Every item in Section 16 of `docs/blueprint.md` has been audited against real implementation files, tests, and benchmark outcomes:

1. [x] **Repository is reproducible from documented setup instructions**: Verified via [docs/setup.md](file:///D:/ARGUS%20AI/docs/setup.md) and automated test suite (`pytest -q` -> 396 passed).
2. [x] **Proxy Security Gateway is the implemented primary integration**: Implemented in [src/argus_ai/proxy/mitmproxy_addon.py](file:///D:/ARGUS%20AI/src/argus_ai/proxy/mitmproxy_addon.py) and [src/argus_ai/proxy/gateway.py](file:///D:/ARGUS%20AI/src/argus_ai/proxy/gateway.py). No secondary proxy or browser extension.
3. [x] **Controlled destination provides independent receipt logs**: Verified via [src/argus_ai/destination/simulator.py](file:///D:/ARGUS%20AI/src/argus_ai/destination/simulator.py) and [tests/integration/test_destination_receipts.py](file:///D:/ARGUS%20AI/tests/integration/test_destination_receipts.py).
4. [x] **Shared analysis API uses validated typed contracts**: Pydantic schemas in [src/argus_ai/core/schemas.py](file:///D:/ARGUS%20AI/src/argus_ai/core/schemas.py); FastAPI router in [src/argus_ai/api/v1/endpoints.py](file:///D:/ARGUS%20AI/src/argus_ai/api/v1/endpoints.py).
5. [x] **Content Inspection Agent is implemented and tested**: Implemented in [src/argus_ai/agents/content_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/content_agent.py); verified in [tests/unit/test_content_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_content_agent.py).
6. [x] **Destination Trust/Context Agent is implemented and tested**: Implemented in [src/argus_ai/agents/destination_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/destination_agent.py); verified in [tests/unit/test_destination_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_destination_agent.py).
7. [x] **Policy Evaluation Agent is implemented and tested**: Implemented in [src/argus_ai/agents/policy_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/policy_agent.py); verified in [tests/unit/test_policy_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_policy_agent.py).
8. [x] **Risk Assessment Agent is implemented and tested**: Implemented in [src/argus_ai/agents/risk_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/risk_agent.py); verified in [tests/unit/test_risk_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_risk_agent.py).
9. [x] **Explanation Agent is implemented and tested**: Implemented in [src/argus_ai/agents/explanation_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/explanation_agent.py); verified in [tests/unit/test_explanation_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_explanation_agent.py).
10. [x] **Orchestrator validates, sequences, times out, and records agent results**: Implemented in [src/argus_ai/orchestrator/pipeline.py](file:///D:/ARGUS%20AI/src/argus_ai/orchestrator/pipeline.py); thread timeout isolation tested in [tests/unit/test_orchestrator.py](file:///D:/ARGUS%20AI/tests/unit/test_orchestrator.py).
11. [x] **Deterministic Decision Engine is the final authority**: Implemented in [src/argus_ai/core/decisions.py](file:///D:/ARGUS%20AI/src/argus_ai/core/decisions.py); final authority over ALLOW/WARN/BLOCK/ESCALATE verified in [tests/unit/test_decision_engine.py](file:///D:/ARGUS%20AI/tests/unit/test_decision_engine.py).
12. [x] **Behavior/Insider-Risk Agent is implemented or explicitly documented as excluded**: Tier 2 approved and implemented in [src/argus_ai/agents/behavior_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/behavior_agent.py); verified in [tests/unit/test_behavior_agent.py](file:///D:/ARGUS%20AI/tests/unit/test_behavior_agent.py).
13. [x] **Optional AI-assisted mode has a provider abstraction, mock tests, safe failure behavior, and measured comparison**: Tier 3 approved and implemented in [src/argus_ai/agents/llm_agent.py](file:///D:/ARGUS%20AI/src/argus_ai/agents/llm_agent.py) and [src/argus_ai/core/llm_provider.py](file:///D:/ARGUS%20AI/src/argus_ai/core/llm_provider.py); evaluated in [docs/ai_evaluation_comparison.md](file:///D:/ARGUS%20AI/docs/ai_evaluation_comparison.md) and [docs/evaluation.md](file:///D:/ARGUS%20AI/docs/evaluation.md).
14. [x] **Safe request is forwarded and destination receipt exists**: Verified empirically in benchmark Report `EVAL-89169D89` (3/3 receipts verified) and [tests/integration/test_proxy_forwarding.py](file:///D:/ARGUS%20AI/tests/integration/test_proxy_forwarding.py).
15. [x] **Prohibited request is blocked and destination receipt is absent**: Verified empirically in benchmark Report `EVAL-89169D89` (3/3 non-receipts verified after positive control) and [tests/integration/test_proxy_enforcement.py](file:///D:/ARGUS%20AI/tests/integration/test_proxy_enforcement.py).
16. [x] **Decision, inspection status, and enforcement outcome are distinct**: Tripartite separation strictly maintained across [src/argus_ai/core/enums.py](file:///D:/ARGUS%20AI/src/argus_ai/core/enums.py), database schema, JSONL logs, and dashboard UI.
17. [x] **PDF/DOCX support is tested for declared cases**: Implemented in [src/argus_ai/document/extractor.py](file:///D:/ARGUS%20AI/src/argus_ai/document/extractor.py); verified in [tests/integration/test_document_inspection.py](file:///D:/ARGUS%20AI/tests/integration/test_document_inspection.py); benchmarked in [docs/evaluation.md](file:///D:/ARGUS%20AI/docs/evaluation.md).
18. [x] **Audit persistence and event queries work**: PostgreSQL/SQLite schema and Alembic migrations in [src/argus_ai/db/](file:///D:/ARGUS%20AI/src/argus_ai/db/); verified in [tests/integration/test_audit_persistence.py](file:///D:/ARGUS%20AI/tests/integration/test_audit_persistence.py).
19. [x] **Dashboard shows actual persisted data and redacts sensitive content**: React 19 + Vite dashboard in [frontend/](file:///D:/ARGUS%20AI/frontend/); visual distinctness and client-side safe text masking verified in [frontend/src/test/SafeText.test.tsx](file:///D:/ARGUS%20AI/frontend/src/test/SafeText.test.tsx) and [frontend/src/test/Dashboard.test.tsx](file:///D:/ARGUS%20AI/frontend/src/test/Dashboard.test.tsx).
20. [x] **Policy versions and changes are auditable if policy management is enabled**: Implemented in [src/argus_ai/policy/manager.py](file:///D:/ARGUS%20AI/src/argus_ai/policy/manager.py); verified in [tests/unit/test_policy_management.py](file:///D:/ARGUS%20AI/tests/unit/test_policy_management.py) and [tests/integration/test_policy_api_and_audit.py](file:///D:/ARGUS%20AI/tests/integration/test_policy_api_and_audit.py).
21. [x] **HTTPS/TLS inspection claims match actual tested configuration**: Phase 19 feasibility lab in [src/argus_ai/tls/](file:///D:/ARGUS%20AI/src/argus_ai/tls/); verified in [tests/integration/test_tls_feasibility_lab.py](file:///D:/ARGUS%20AI/tests/integration/test_tls_feasibility_lab.py); honest metadata-only CONNECT status maintained.
22. [x] **Security/privacy requirements are reviewed**: Zero secrets in repo; transient in-memory content boundary verified; ReDoS resistance tested; prompt injection tags enforced; vulnerability scans recorded.
23. [x] **All automated tests have recorded outcomes**: Full test suite passes completely: 396/396 backend tests in 193.88s; 20/20 frontend tests in 0.81s. Zero failures.
24. [x] **Evaluation metrics are measured and reproducible**: Measured via [scripts/run_evaluation.py](file:///D:/ARGUS%20AI/scripts/run_evaluation.py); documented in [docs/evaluation.md](file:///D:/ARGUS%20AI/docs/evaluation.md) and [data/evaluation/latest_evaluation_report.json](file:///D:/ARGUS%20AI/data/evaluation/latest_evaluation_report.json).
25. [x] **Documentation and diagrams match the real implementation**: Updated in [docs/architecture.md](file:///D:/ARGUS%20AI/docs/architecture.md), [docs/data_flow.md](file:///D:/ARGUS%20AI/docs/data_flow.md), [docs/demo_script.md](file:///D:/ARGUS%20AI/docs/demo_script.md), [docs/testing.md](file:///D:/ARGUS%20AI/docs/testing.md), and [docs/setup.md](file:///D:/ARGUS%20AI/docs/setup.md).
26. [x] **Known limitations and unsupported cases are explicit**: Documented across all 21 phases in [docs/limitations.md](file:///D:/ARGUS%20AI/docs/limitations.md) and [docs/supported_traffic.md](file:///D:/ARGUS%20AI/docs/supported_traffic.md).
27. [x] **Final demo can be run from a clean setup**: Step-by-step reproducible commands for Demos A, B, C, D, E provided in [docs/demo_script.md](file:///D:/ARGUS%20AI/docs/demo_script.md).
28. [x] **[v2.1] Decision Precedence Table is implemented and every row is tested**: Rows 1–7 verified via table-driven tests in [tests/unit/test_decision_engine.py](file:///D:/ARGUS%20AI/tests/unit/test_decision_engine.py).
29. [x] **[v2.1] All Tier 1 phases are complete; every Tier 2/3 phase is either complete or documented as excluded**: All 21 phases (Tier 1: 0–12, 14, 17, 20; Tier 2: 13, 15, 18; Tier 3: 16, 19) are fully implemented and verified with owner authorization recorded in D10.

