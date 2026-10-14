ARGUS AI
FULL-FLEDGED IMPLEMENTATION BLUEPRINT
Zero-to-Complete Proxy Security Gateway + Multi-Agent Analysis Platform
Version 2.2 | Baseline: 0 LOC

PURPOSE OF THIS DOCUMENT
This is the complete implementation blueprint for coding agents. It covers the
whole project from an empty repository to a tested, demonstrable final-year
prototype, including the proxy gateway, shared analysis service, multi-agent
system, enforcement, audit database, administrator dashboard, evaluation,
security, documentation, and final demonstration.

PRIMARY IMPLEMENTATION: Proxy Security Gateway.
Do not implement a second integration approach as part of this plan.
Keep the core analysis system modular and independent from proxy plumbing so
its modules remain reusable if the project owner approves a future change.
That architectural flexibility is not a second current workstream.

PROJECT NAME: Always write “ARGUS AI”.
STARTING STATE: 0 LOC. Inspect the actual workspace before changing anything.
EXECUTION MODEL: One phase per agent task, with explicit acceptance gates.
Do not ask an agent to implement the entire project in one unreviewed run.

REVISION NOTES (v2.1 -> v2.2) - TECHNOLOGY STACK REFINED
 1. Consolidated the approved runtime, proxy, API, schema, database, and UI stack.
 2. Clarified the staged Python orchestrator as the baseline; LangGraph remains optional.
 3. Explicitly excluded unapproved vector databases, OCR, and parallel frameworks.
 4. Added Ruff, dependency-locking, and offline-test expectations.
 5. Clarified optional LLM and behavior-ML dependencies, plus security boundaries.

REVISION NOTES (v2.0 -> v2.1) - FLAWS FOUND AND FIXED
Marked "[v2.1]" in the text below. Summary:
 1. Diagram contradicted the workflow (agents drawn parallel; explanation drawn
    before the decision). Replaced with a staged, dependency-correct diagram.
 2. Normalized event had no field carrying content to inspect, yet agents must
    not receive raw payloads. Added a transient, in-memory-only content field.
 3. Decision engine had no precedence table: how score, inspection status and
    failure policy combine into ALLOW/WARN/BLOCK/ESCALATE was undefined. Added.
 4. Phase order gap: enforcement/correlation tests (Phase 11) required audit
    rows that only exist in Phase 14. Added an interim JSONL enforcement log.
 5. Inspection/enforcement enums were defined only in Phase 12 but needed from
    Phase 3. Names are now fixed in Phase 3.
 6. WARN/ESCALATE behavior was left open. Recommended defaults added.
 7. mitmproxy-specific pitfalls added (async hooks, body limits, decompression,
    localhost proxy bypass, proxy->API auth).
 8. Timeouts cannot interrupt synchronous regex/parsers; ReDoS risk. Added
    thread/process isolation and linear-time-regex requirement.
 9. Document phase lacked multipart parsing, magic-byte typing, zip/PDF bomb
    limits and subprocess isolation. Added.
10. "Blocked request never arrived" proof could pass because the destination
    was down or slow. Added positive-control and settle-time requirement.
11. Fail-closed semantics clarified (all in-scope traffic is refused).
12. Evaluation could be trivially perfect (detectors tested on the markers they
    were written for). Added held-out and adversarial variants.
13. Scope risk: 20 phases for one final-year project. Added priority tiers
    and a cut line.
14. Agent-workflow gaps: blueprint copy, CLAUDE.md/AGENTS.md, branch/tag per
    phase, handoff template, per-phase context pack.
15. Naming/consistency fixes (table names, Phase 18 vs Phase 4 duplication,
    docs-to-phase ownership, Python version vs mitmproxy requirement).

========================================================================
CONTENTS
========================================================================
1. Project goal and definition of complete
2. Product scope and explicit non-goals
3. Architecture and trust boundaries
4. Technology choices
5. Complete multi-agent design
6. Agent contracts and orchestration rules
7. Data contracts and database model
8. Proxy enforcement and inspection limitations
9. Phase roadmap and detailed acceptance gates
10. Repository structure
11. Security, privacy, and reliability requirements
12. Testing and evaluation plan
13. Coding-agent operating protocol
14. Phase prompt templates
15. Final demonstration script
16. Definition of done

========================================================================
1. PROJECT GOAL AND DEFINITION OF COMPLETE
========================================================================

ARGUS AI is a research prototype for enterprise data protection and insider-risk
detection. It observes supported traffic explicitly routed through a configured
security proxy, determines whether request content is available for inspection,
analyses inspectable prompts and supported document uploads, evaluates policy
and destination context, assembles risk signals, makes a deterministic policy
decision, enforces that decision where supported, and records an auditable
explanation.

The implementation is complete only when the end-to-end flow is operational:
configured test client -> proxy -> request inspection -> agent orchestration ->
deterministic decision -> actual proxy enforcement -> audit database -> admin UI.

Required outcomes:
A. Safe synthetic request is forwarded and the controlled destination records it.
B. Prohibited synthetic request is blocked before forwarding.
C. The controlled destination's independent receipt log proves that the blocked
   request never arrived.
D. Multiple analysis agents produce structured, testable outputs under an
   orchestrator.
E. The deterministic decision engine retains final authority over enforcement.
F. The system records policy decision, inspection status, and enforcement
   outcome separately.
G. Administrators can review event metadata, agent findings, rule matches,
   risk factors, explanation, and enforcement result without exposing raw
   sensitive content by default.
H. PDF and DOCX inspection works for the explicitly supported test cases.
I. Unit, API, integration, security, and evaluation tests run reproducibly.
J. Setup, run, test, limitations, and demo instructions are documented.
K. Evaluation results are measured from real test runs; no metrics are invented.

This is a research prototype, not a claim of universal enterprise protection or
a production replacement for commercial DLP/SWG/endpoint products.

========================================================================
2. PRODUCT SCOPE AND EXPLICIT NON-GOALS
========================================================================

IN SCOPE
- Proxy Security Gateway using a maintained proxy framework.
- Explicitly configured local test client and controlled destination.
- Request classification and content-availability tracking.
- Text inspection and deterministic sensitive-data detectors.
- Supported PDF and DOCX extraction.
- Destination trust signals based on explicit local configuration.
- Policy evaluation with mandatory deterministic rules.
- A multi-agent analysis workflow with bounded, typed agent contracts.
- Risk assessment with a documented scoring rubric.
- Explanation generation grounded in actual evidence.
- Deterministic final decision engine.
- ALLOW, WARN, BLOCK, and ESCALATE decision labels.
- Actual enforcement outcome tracking.
- Audit persistence and admin dashboard.
- Synthetic evaluation dataset and performance/security measurements.
- Optional LLM provider behind an interface, with mock mode for tests.
- Documented and explicitly limited HTTPS-inspection feasibility lab.

OUT OF SCOPE FOR THE INITIAL COMPLETE PROJECT
- Intercepting third-party traffic without authorization.
- Bypassing certificate pinning.
- Claiming ordinary HTTPS CONNECT tunnelling reveals encrypted request bodies.
- Claiming universal support for HTTP/3/QUIC, streaming uploads, every browser,
  every upload host, or all application-specific request flows.
- Real-user surveillance without explicit authorization and governance.
- Autonomous agents with arbitrary shell, browser, network, or database tools.
- Letting an LLM directly allow or block network requests.
- Storing raw prompts, files, credentials, cookies, or authorization headers by
  default.
- Training a custom deep model without a labelled dataset and an evaluation plan.
- Adding a browser extension or a second integration approach in this plan.
- Building complex enterprise deployment features before local enforcement
  and tests are reliable.

IMPORTANT HTTPS LIMITATION
Ordinary HTTPS CONNECT mode generally exposes tunnel metadata, not the
encrypted HTTP request body. Body inspection requires explicitly configured
and authorized TLS interception in a controlled test environment where the
test client trusts the test CA. If a request body is unavailable, ARGUS AI must
not claim it inspected the content or that the content is safe. HTTP/3/QUIC,
certificate pinning, streaming, and application-specific upload behavior may
remain unsupported and must be labelled honestly.

========================================================================
3. ARCHITECTURE AND TRUST BOUNDARIES
========================================================================

Logical flow:

[Explicitly configured test client]
              |
              v
[Proxy Adapter: mitmproxy]
              |
              v
[Request Classifier + Inspection Status]
              |
              v
[Content Extraction / Redaction / Evidence Preparation]
              |
              v
[Analysis API: FastAPI]
              |
              v
[Orchestrator]   [v2.1: staged, dependency-correct]
      |
      v
STAGE 1 (independent; may run concurrently):
[Content Agent]   [Destination Agent]   [Behavior Agent*]
        \                |                  /
         v               v                 v
STAGE 2:           [Policy Agent]
        (needs content findings + destination class)
                         |
                         v
STAGE 3:           [Risk Agent]
        (needs all validated findings + inspection status)
                         |
                         v
                [Evidence Aggregator]
                         |
                         v
   [Deterministic Decision Engine]
              |
              v
STAGE 4: [Explanation Agent]
        (explains the final decision; cannot change it)
              |
              v
       [Proxy Enforcement]
              |
       +------+-------------------+
       |                          |
       v                          v
[Audit Repository]        [Controlled Destination]
       |                          |
       v                          v
[Admin Dashboard]         [Independent Receipt Log]

Trust boundaries:
1. Client traffic is untrusted input.
2. Extracted text and file metadata are untrusted input.
3. Agent/LLM outputs are untrusted proposals until schema-validated.
4. Policy configuration is trusted only after validation and authorization.
5. The deterministic decision engine is the only authority for final decisions.
6. Proxy enforcement is not assumed successful until its outcome is recorded.
7. Destination receipt records are the independent source of truth for test
   receipt/non-receipt.
8. Audit/UI layers must not expose raw sensitive content by default.

ARCHITECTURAL PRINCIPLES
- One repository and a modular application; no microservices unless a measured
  requirement justifies them.
- Proxy adapter must call the analysis service through a typed contract.
- Agents must be modules/services with defined inputs and outputs, not vague
  prompts scattered throughout the codebase.
- Agents do not communicate through arbitrary free-form chat. They return
  structured findings.
- The orchestrator manages order, timeouts, validation, partial failures, and
  correlation IDs.
- The deterministic decision engine resolves conflicts and applies mandatory
  rules.
- Every event has one correlation ID across proxy, agents, decision, audit, and
  destination test records.
- [v2.1] Agents run in dependency stages (see diagram). The explanation is
  generated AFTER the decision, because it explains the decision.
- [v2.1] Inspectable content exists only as a transient in-memory field for the
  duration of one analysis call (see Section 7). It is never persisted, logged,
  or included in repr/serialization of events.
- [v2.1] The proxy->analysis API link and the events/dashboard API are not
  open endpoints: bind to localhost and require a shared-secret/API-key header
  even in local mode, so a stray local process cannot forge decisions or read
  events.

========================================================================
4. TECHNOLOGY CHOICES — UPDATED BASELINE (v2.2)
========================================================================

The following stack is the single approved baseline for the current
Proxy Security Gateway implementation. Add dependencies only in the phase
that needs them; do not introduce parallel frameworks or infrastructure
without an explicit owner decision.

CORE RUNTIME AND PROXY
- Python: select one version in Phase 1 that is supported by the chosen
  mitmproxy release and every pinned dependency. Record the exact version in
  docs/setup.md and enforce it through the project environment/lock file.
- mitmproxy: primary proxy integration and request/response hooks. Do not
  build a proxy from scratch or add a second integration approach.
- httpx (async client): proxy-to-analysis-API requests with explicit
  connect/read/write/pool timeouts and bounded retries where safe.
- FastAPI: analysis API and event/query endpoints.
- Pydantic v2: validated request/response contracts, agent findings, policy
  inputs, and decision outputs. Use typed models rather than free-form agent
  messages.
- pytest: unit, integration, security-regression, and end-to-end tests.
- Ruff: formatting/linting and basic code-quality checks. Keep it as the
  single Python lint/format tool unless a concrete need justifies another.

ANALYSIS AND MULTI-AGENT WORKFLOW
- Implement the staged orchestrator as explicit Python modules first. It must
  enforce ordering, typed inputs/outputs, deadlines, failure states, and
  deterministic fallbacks.
- Specialized components: content inspection, behavior signals, policy
  evaluation, destination trust, business impact, risk aggregation, decision,
  and explanation/reporting. Use deterministic implementations wherever
  practical; each component returns structured evidence, not enforcement.
- The deterministic Decision Engine remains the only final authority for
  ALLOW, WARN, BLOCK, or ESCALATE. Mandatory policy and inspection/failure
  rules cannot be overridden by a model or agent.
- LangGraph is optional and may be added only after a measured need is
  documented and the owner approves the dependency. Do not add CrewAI or
  AutoGen alongside it.
- LLM integration: optional provider adapter, disabled by default, configured
  through environment variables, with a mock provider for tests. LLM output
  is advisory and schema-validated; no LLM call is required for core tests.
- Behaviour ML: not required for the first deterministic baseline. Add
  scikit-learn only in the approved behavior-model phase if the selected
  method and available evaluation data justify it. Do not claim a trained or
  validated model without measured results.
- Vector database: not part of the baseline. Add Qdrant or Chroma only if a
  documented retrieval requirement is approved.
- OCR: out of baseline. Do not add OCR without separate approval and tests.

CONTENT AND FILE INSPECTION
- Python standard library for safe request normalization and bounded parsing
  where appropriate.
- PyMuPDF: PDF text extraction in the document-inspection phase.
- python-docx: DOCX text extraction in the document-inspection phase.
- Use file magic bytes to identify file type; do not trust extension or
  declared MIME type alone.
- Run risky document extraction in an isolated subprocess with explicit
  CPU, memory, file-size, page-count, archive expansion, and time limits.
- Do not retain original uploads or full extracted text by default.
- Use bounded/reviewed regular expressions or a linear-time regex engine for
  untrusted input. Never run unbounded synchronous parsing in the proxy hook.

PERSISTENCE AND AUDIT
- PostgreSQL: durable event, findings, policy, decision, and enforcement data.
- SQLAlchemy 2.x: database models and repository/data-access layer.
- Alembic: versioned schema migrations.
- Store timestamps in UTC; add indexes for event/correlation IDs, timestamp,
  decision, and enforcement fields as specified by the data model.
- JSONL is an interim enforcement/correlation log before the database phase;
  it is not a replacement for PostgreSQL in the completed system.
- Keep persistence code separate from the proxy and agent logic. Define and
  test behavior for database outages; never silently lose a security decision.

ADMIN DASHBOARD
- React + TypeScript + Vite: dashboard application.
- Tailwind CSS: styling.
- Use a typed API client and server-side pagination/filtering through the
  FastAPI API. Keep the dashboard read-only for policy decisions and
  enforcement; it must not bypass the Decision Engine.
- Display inspection status, decision, enforcement result, reason codes,
  agent status, and redacted evidence. Do not expose raw prompts, files,
  secrets, or full extracted content by default.
- Do not add a second frontend framework or a separate backend such as Django.

LOCAL DEVELOPMENT AND OPERATIONS
- Docker Compose: local PostgreSQL and repeatable supporting services when
  persistence is introduced; the core app should remain debuggable locally.
- .env.example: placeholders only. Never commit API keys, database passwords,
  proxy CA private keys, tokens, or real sensitive data.
- Pin dependencies using a lock file and document installation/test commands.
- Tests must run offline and without an LLM API key. Use synthetic data and a
  controlled HTTP destination simulator with independent receipt logs.
- Keep application logs structured and redacted. Add monitoring infrastructure
  only if a concrete evaluation or demonstration need is established.

SECURITY AND RELIABILITY LIBRARIES / RULES
- Use the standard secure configuration and validation facilities of the
  selected frameworks; do not add an authentication framework until the
  Phase 9/10 API-auth and D9 admin-auth decisions specify the need.
- Enforce request/body limits, inspection timeouts, API authentication,
  least privilege, and explicit fail-open/fail-closed behavior.
- Track inspection status separately from policy decision and enforcement
  result. Unsupported or unavailable content must never be labelled safe.
- Do not claim universal HTTPS body inspection. HTTPS CONNECT is metadata-only
  unless an explicitly authorized TLS lab exposes the body. Document protocol,
  pinning, streaming, and size limitations.

DEPENDENCY DISCIPLINE
- Choose versions in Phase 1 based on compatibility, pin them, and record them
  in docs/setup.md and the dependency lock file.
- Add each dependency only in its owning phase and explain its purpose.
- Keep the architecture modular, but do not implement a second gateway or
  integration path.
- Record major technology choices and any owner-approved deviations in
  docs/technology_stack.md.
- The stack is a development baseline, not a claim that every component is
  already implemented.

========================================================================
========================================================================
5. COMPLETE MULTI-AGENT DESIGN
========================================================================

Agent components are distinct, typed modules coordinated by the orchestrator.
They do not all need an LLM. Deterministic agents are easier to test and are
appropriate for security-critical signals. LLM-backed agents are advisory and
must have deterministic fallbacks.

AGENT 1 — CONTENT INSPECTION AGENT
Purpose:
Inspect content that the proxy can actually access and identify candidate
sensitive-data findings.

Inputs:
- event ID and correlation ID;
- inspection status;
- content type and size;
- extracted text or redacted content representation;
- extraction metadata.

Responsibilities:
- verify the content is eligible for inspection;
- invoke deterministic detectors;
- optionally request AI-assisted semantic classification through the provider
  interface once approved;
- return category, detector/rule ID, evidence location, confidence/strength,
  redacted evidence, and inspection limitations.

Output example:
{
  "agent_name": "content_inspection",
  "status": "completed",
  "findings": [
    {
      "category": "synthetic_secret",
      "rule_id": "TEST_SECRET_001",
      "severity": "critical",
      "confidence": 1.0,
      "evidence_redacted": "[REDACTED TEST SECRET]",
      "source": "deterministic"
    }
  ],
  "limitations": []
}

Rules:
- Never return raw secrets in default logs.
- Never label unavailable content as clean.
- Findings are evidence, not final decisions.
- Deterministic patterns are required even if an LLM is configured.
- [v2.1] Detectors run regexes on untrusted input. Prevent catastrophic
  backtracking (ReDoS): use a linear-time engine or bounded patterns, cap input
  length per detector, and include adversarial-input timing tests.
- [v2.1] Content arrives via the transient in-memory field only (Section 7).

AGENT 2 — POLICY EVALUATION AGENT
Purpose:
Evaluate the event against validated, versioned policy rules.

Inputs:
- normalized event metadata;
- content findings;
- destination classification;
- user/session attributes when available and authorized;
- active policy version.

Responsibilities:
- match policy conditions;
- identify mandatory rules;
- return matched rule IDs, severity, required action, and rationale code;
- detect conflicting or invalid policy configuration.

Output:
- status;
- matched_rules[];
- mandatory_actions[];
- reason_codes[];
- policy_version.

Rules:
- Policy evaluation must be deterministic.
- Invalid policy config must fail visibly and must not silently disable controls.
- LLM output cannot override mandatory policy.

AGENT 3 — DESTINATION TRUST / CONTEXT AGENT
Purpose:
Classify the destination using configured local policy data and available
metadata, not unsupported claims about reputation.

Inputs:
- destination host, port, scheme, method;
- locally configured destination categories/allowlists/denylists;
- optional approved threat-intelligence input only if later configured.

Responsibilities:
- classify destination as approved, restricted, unknown, or prohibited;
- apply explicit local lists and policy labels;
- return evidence source and freshness when applicable.

Rules:
- Unknown does not automatically mean malicious.
- Do not claim live reputation checking if none exists.
- Do not make ungrounded safety claims from a hostname alone.

AGENT 4 — BEHAVIOR / INSIDER-RISK SIGNAL AGENT
Purpose:
Calculate limited, explainable behavioral signals from authorized, synthetic
or policy-approved event history.

Initial implementation:
- repeated sensitive attempts within a configured window;
- repeated blocked attempts;
- unusual event frequency against a simple baseline;
- repeated access to restricted destinations.

Inputs:
- current event;
- minimal historical aggregates;
- synthetic or authorized pseudonymous session ID;
- configured time window and thresholds.

Outputs:
- signal IDs;
- observed counts and baseline;
- severity;
- confidence/limitations.

Rules:
- Start with deterministic thresholds and aggregation.
- No real-user monitoring without authorization.
- No claims of machine-learning anomaly detection unless a model and labelled
  evaluation set are implemented.
- Missing history means “insufficient history,” not “normal behavior.”
- Keep the agent off or neutral when no valid session identifier exists.

AGENT 5 — RISK ASSESSMENT AGENT
Purpose:
Combine validated findings into a transparent risk score and level.

Inputs:
- content findings;
- policy findings;
- destination classification;
- behavior signals;
- inspection status;
- documented scoring configuration.

Outputs:
- score from 0 to 100;
- risk level such as low, medium, high, critical;
- feature contributions;
- missing-data/limitations list;
- scoring version.

Rules:
- Use a documented deterministic rubric first.
- Do not claim empirical calibration without measured evaluation.
- Score does not replace policy decisions.
- Mandatory block rules remain authoritative even if the score is low.
- Unknown/inspected status must affect confidence or limitations, not silently
  be treated as low risk.

AGENT 6 — EXPLANATION AGENT
Purpose:
Generate a concise explanation grounded in validated findings and the final
decision.

Inputs:
- final decision;
- matched rules;
- risk factors and contributions;
- inspection status;
- enforcement status if available.

Outputs:
- summary;
- key reasons;
- matched rule references;
- uncertainty/limitations;
- administrator-facing recommendation.

Implementation order:
1. Template-based explanation from structured evidence.
2. Optional LLM paraphrase of the already-validated evidence.
3. Validate output, prohibit unsupported claims, and fall back to templates.

Rules:
- It explains; it does not decide.
- It must not invent evidence, policy, or inspection results.
- Never send raw payloads to an external model by default.
- Treat prompt-injection text inside inspected content as untrusted data, not
  as instructions to the explanation agent.

AGENT 7 — ORCHESTRATOR
Purpose:
Run the agents in a controlled workflow and collect their structured results.

Responsibilities:
- create and propagate correlation IDs;
- validate normalized input;
- determine which agents are eligible to run;
- run independent agents in a controlled order or concurrently only when safe;
- enforce timeouts and output-size limits;
- validate each agent's schema;
- record agent status and latency;
- handle missing/failed agent results;
- aggregate findings;
- pass validated results to risk assessment and the deterministic decision
  engine;
- produce one stable analysis response.

Rules:
- No arbitrary tool execution.
- No infinite agent loops.
- No agent may recursively create unlimited agents.
- Agent count and execution budget are fixed in configuration.
- A failed agent is recorded as failed, not silently treated as no findings.
- If required analysis is missing, use the configured safe failure policy.
- LLM/provider outages must not break deterministic mandatory rules.

DETERMINISTIC DECISION ENGINE — NOT AN LLM AGENT
Purpose:
Produce the only authoritative final policy decision.

Decision labels:
- ALLOW
- WARN
- BLOCK
- ESCALATE

Rules:
- Mandatory BLOCK policies have highest precedence.
- Explicit policy deny rules cannot be overridden by risk score or explanation.
- WARN and ESCALATE require defined proxy behavior; do not pretend that an
  approval workflow exists unless it is actually implemented.
- When body content is unavailable, decision behavior follows an explicit
  inspection policy. It must not infer content safety.
- Store the policy decision separately from the actual enforcement status.
- The proxy adapter must enforce the returned decision for supported requests.

DECISION PRECEDENCE TABLE [v2.1 - normative; was missing in v2.0]
The Decision Engine evaluates these rows in order; the first row that applies
fixes the minimum outcome, and later rows may only make the outcome stricter,
never more lenient. Strictness order: BLOCK > ESCALATE > WARN > ALLOW.
 1. Decision-engine/policy-load internal error or invalid policy ->
    configured failure policy (fail-closed by default in test policy). Never
    a silent ALLOW.
 2. Any mandatory BLOCK rule matched (from completed checks) -> BLOCK. This
    stands even if other agents failed or the risk score is low.
 3. Other explicit policy rule actions (deny/warn/escalate) -> strictest wins.
 4. inspection_status != inspected -> apply the inspection policy for that
    status x destination class (configured, e.g. metadata_only to an unknown
    destination -> ESCALATE; to an approved destination -> ALLOW with the
    limitation recorded). The config must define every status; no implicit
    default. Never treat as "safe".
 5. analysis_complete == false (agent failed/timed out) -> apply the failure
    policy for incomplete analysis, unless row 2 already produced BLOCK.
 6. Risk score thresholds: the score may RAISE the outcome to WARN or ESCALATE.
    Recommended default: a score alone never produces BLOCK (it is an
    uncalibrated rubric). risk_score == null -> thresholds skipped, limitation
    recorded, conservative setting from the failure policy applies.
 7. Otherwise -> ALLOW.
Every decision records which row determined it (reason code) so the audit trail
can show "why". Phase 8 must have table-driven tests covering every row.

AGENT EXECUTION MODEL
- The content, policy, and destination agents are core.
- Risk assessment and explanation are core.
- Behavior signals are implemented after event history/audit storage exists.
- All agents have stable interfaces and tests.
- AI-assisted classification/paraphrasing is optional through a provider
  interface; tests use deterministic fixtures/mock providers.
- Do not make project success depend on a paid model API being available.
- Agent findings are advisory evidence; deterministic policy remains final.

========================================================================
6. AGENT CONTRACTS AND ORCHESTRATION RULES
========================================================================

Every agent must implement a common interface conceptually equivalent to:

AgentInput:
- event_id
- correlation_id
- normalized_event
- relevant_prior_findings
- policy/configuration version
- deadline/timeout budget

AgentResult:
- agent_name
- status: completed | skipped | failed | timed_out
- schema_version
- started_at
- completed_at
- latency_ms
- findings[]
- reason_codes[]
- limitations[]
- error_code (sanitized; no secret payloads)

Contract requirements:
1. Validate inputs before execution.
2. Validate output against Pydantic models.
3. Never pass unnecessary raw payload to agents.
4. Apply per-agent timeout.
5. Bound result count and output size.
6. Catch errors at the orchestration boundary and record them.
7. Avoid logging prompt text, files, secrets, or provider credentials.
8. Record model/provider name and version when an LLM is used.
9. Store enough provenance to explain why a result was produced.
10. Make outputs deterministic in tests.

Suggested workflow:
1. Validate event and inspection status.
2. Run content inspection if content is available.
3. Run destination trust assessment.
4. Run policy evaluation using current findings.
5. Run behavior analysis if an authorized session ID and history exist.
6. Run risk assessment from validated findings.
7. Apply deterministic decision precedence.
8. Generate evidence-grounded explanation.
9. Return analysis result to proxy.
10. Record agent statuses and latencies with the audit event.
11. Proxy performs enforcement and records the enforcement outcome.

A mandatory policy can be evaluated early for efficiency, but the system must
still record which checks ran and which were skipped. Any optimization must
preserve the documented policy precedence.

[v2.1] Dependencies and execution: steps 2, 3 and 5 are independent and may run
concurrently; step 4 needs 2 and 3; step 6 needs 2-5; step 8 needs 7.
CPU-bound agents (regex detectors, document parsers) must run in worker
threads/processes: asyncio timeouts cannot interrupt a synchronous call, so a
"timed out" agent would otherwise keep consuming the proxy's resources.

Failure handling:
- Content agent failure: mark analysis incomplete; apply configured policy.
- Destination agent failure: mark destination unknown; do not invent a result.
- Behavior agent failure: omit behavioral contribution but record failure.
- Risk agent failure: use documented conservative policy behavior; do not invent
  a score.
- Explanation agent failure: use deterministic template explanation.
- LLM provider failure: use deterministic fallback; mandatory rules still run.
- Analysis API unavailable: proxy follows explicitly configured fail-open or
  fail-closed behavior and logs enforcement outcome.
- Decision engine failure: never silently forward as though the request passed.

========================================================================
7. DATA CONTRACTS AND DATABASE MODEL
========================================================================

NORMALIZED EVENT
Required/typical fields:
- event_id: UUID
- correlation_id: UUID
- timestamp_utc
- source_type
- method
- scheme
- destination_host
- destination_port
- sanitized_path
- content_type
- content_length
- inspection_status
- extraction_status
- pseudonymous_session_id (optional, policy-approved)
- content_fingerprint (optional, keyed/hash strategy documented)
- redacted_evidence (optional and size-limited)
- metadata (allowlisted fields only)
- inspectable_content [v2.1] (TRANSIENT: in-memory only, size-bounded, excluded
  from persistence, logging, repr/serialization-to-storage, and from the audit
  and events APIs. The Content Inspection Agent needs real text to detect
  anything; this is the only sanctioned channel for it. Findings carry
  redacted evidence and offsets, never the text itself.)

Do not store raw request bodies, cookies, authorization headers, passwords,
API keys, or full document text by default.

ANALYSIS RESPONSE
- event_id
- correlation_id
- policy_decision
- risk_score (nullable only if assessment failed; do not substitute a fake 0)
- risk_level
- matched_rule_ids[]
- reason_codes[]
- agent_results[]
- inspection_status
- analysis_complete
- explanation
- policy_version
- detector_version
- scoring_version
- analysis_latency_ms

ENFORCEMENT RESULT
- event_id
- correlation_id
- policy_decision
- enforcement_status
- enforcement_action
- enforcement_error_code (sanitized/optional)
- proxy_response_status
- destination_test_receipt_id (test-only optional)
- enforced_at

Recommended database tables:
1. events
2. agent_runs
3. findings
4. policy_decisions
5. enforcement_results
6. policy_versions
7. destination_categories
8. behavior_aggregates (only after behavior phase)
9. audit_admin_actions (only for administrative changes if applicable)

Use migrations and indexes for event ID, correlation ID, timestamp, decision,
and enforcement status. Store timestamps in UTC. Apply retention/deletion
policy for synthetic test records. Avoid duplicate storage of sensitive
evidence.

Keep these three statuses distinct.

policy_decision:
- ALLOW
- WARN
- BLOCK
- ESCALATE

enforcement_status:
- forwarded
- blocked
- warning_returned
- forwarded_with_warning   [v2.1: forwarded to destination AND flagged]
- escalated
- enforcement_failed
- not_applicable

inspection_status:
- inspected
- metadata_only
- unsupported_content_type
- unsupported_protocol
- body_too_large
- extraction_failed
- not_attempted
- analysis_unavailable

[v2.1] Note: analysis_unavailable overlaps with the analysis_complete flag.
Define it precisely in Phase 3: it means the analysis service could not be
reached or returned nothing usable, so inspection never happened. A failed
individual agent is NOT analysis_unavailable; it is recorded in agent_results
and sets analysis_complete=false.

========================================================================
8. PROXY ENFORCEMENT AND INSPECTION LIMITATIONS
========================================================================

Proxy adapter requirements:
- Use mitmproxy-supported hooks and lifecycle.
- Bind locally by default; do not expose the proxy to a LAN without explicit
  configuration and approval.
- Do not silently route all machine traffic through the proxy.
- Normalize requests and call the analysis API with a strict timeout.
- Forward only after the deterministic decision allows it.
- Block before forwarding when the decision is BLOCK and request handling is
  supported.
- Record actual outcome, not just intended outcome.
- Correlate requests across proxy, analysis API, audit database, and test
  destination.
- Handle API errors, invalid responses, upstream errors, and process shutdown.
- Use a unique request ID in test cases.

mitmproxy implementation notes [v2.1]:
- Hooks run on mitmproxy's asyncio event loop. Use async hooks and an async
  HTTP client for the analysis call; a blocking call stalls every flow.
- To block, set the response inside the request hook before any upstream
  connection is made, then prove non-receipt via the destination log.
- Configure body-size handling deliberately. Large/streamed bodies that are not
  buffered cannot be inspected: record body_too_large/unsupported status and
  apply the policy for that status.
- Content-Encoding (gzip/deflate/br): decode with a hard cap on decompressed
  size (decompression-bomb defence); on cap breach mark extraction/limit status.
- Localhost pitfall: many clients and all common browsers bypass proxies for
  localhost/127.0.0.1, and a proxy can mishandle requests looped back to its
  own address. The test client must set the proxy explicitly, and tests must
  verify the proxy log contains an entry for each test request ID (a request
  that bypassed the proxy would otherwise look like "forwarded"). Consider a
  non-loopback test hostname for the destination.
- Proxy->analysis API calls carry the shared-secret header (Section 3).
- The proxy must pass the test request ID through unchanged and must not add
  its own copy to forwarded requests (keeps the receipt log independent).
- Pseudonymous session ID, if used, comes from one allowlisted client header
  defined in Phase 11; absent header means "no session" (Phase 15 neutral).

Fail-open/fail-closed:
- Define a configuration setting and document its implications.
- Do not silently pick a global behavior for every environment.
- For the security demonstration, explicitly configure the test policy to
  avoid forwarding prohibited requests when analysis is unavailable.
- Record when a failure policy, rather than normal analysis, determined the
  action.
- [v2.1] Clarification: when the analysis service is down the proxy cannot tell
  prohibited from safe traffic. "Fail-closed" therefore refuses ALL in-scope
  requests, and "fail-open" forwards all of them. Demonstrate and document this
  trade-off honestly; do not describe fail-closed as "still blocking only
  prohibited content".

Inspection:
- HTTP body inspection can be used for the local controlled test where body
  content is available.
- Ordinary HTTPS CONNECT generally exposes only tunnel metadata.
- TLS interception must be explicitly configured and authorized for a dedicated
  test client and controlled destination.
- Never bypass certificate pinning or inspect third-party traffic without
  authorization.
- Oversized, streaming, compressed, malformed, or unsupported requests must
  receive an accurate inspection status.
- Do not claim HTTP/3/QUIC or universal application support unless tested.

WARN and ESCALATE:
- A proxy cannot magically show a reliable user approval workflow to every
  application. Define the actual supported behavior (for example a denial page
  for a browser test client, a warning response for a controlled HTTP client,
  or an audit escalation) and test it.
- If there is no implemented approval workflow, ESCALATE means record and
  flag for administrator review, not pretend a human approved the request.
- [v2.1] Recommended defaults (owner confirms in Phase 11 BEFORE coding):
  WARN     -> request is forwarded, flagged in audit, response header
              X-ARGUS-Warning added; enforcement_status = forwarded_with_warning.
  ESCALATE -> request is NOT forwarded; client receives a clear "held for
              review" response; flagged for admin; enforcement_status =
              escalated. No release workflow exists, so this is effectively a
              block with a different reason code and must be documented as such.
  Test both against the destination receipt log (WARN present, ESCALATE absent).

========================================================================
9. PHASE ROADMAP — COMPLETE IMPLEMENTATION
========================================================================

Each phase must be a separate coding-agent task. The agent must stop after its
exit gate and return a handoff report. Later phases must not be pulled forward
without approval.

PRIORITY TIERS AND CUT LINE [v2.1]
Twenty-one phases is a large scope for one final-year project. Build in tiers so
a finished, demonstrable system exists early and later phases only add to it.
 TIER 1 (required for a credible final demo): Phases 0-12, 14, 17 (minimal:
   event list + event detail + agent statuses), 20 (core evaluation + docs).
   Phase 12 is Tier 1 because Demo D and the honesty claims depend on it.
 TIER 2 (strongly recommended): Phase 13 (PDF/DOCX), Phase 15 (behavior),
   Phase 18 (policy management).
 TIER 3 (optional/stretch): Phase 16 (LLM provider), Phase 19 (TLS lab).
 Rules:
 - Do not start a Tier 2/3 phase until Tier 1 gates are met and owner approves.
 - Any skipped phase must be documented in docs/limitations.md with reason and
   impact, and the matching Definition-of-Done and Demo items marked excluded.
   (Demo E needs Phase 13; Demo C's provider case needs Phase 16.)
 - The owner records calendar dates per phase in docs/phase_status.md and sets
   the feature-freeze date; Phase 20 is never squeezed out by earlier phases.
 - Phase 17 depends on Phase 14 (it reads persisted events).

----------------------------------------------------------------------
PHASE 0 — WORKSPACE AUDIT AND CHARTER
----------------------------------------------------------------------

Goal:
Establish the true starting state and protect existing work.

Tasks:
1. Inspect files, Git status, runtime versions, documentation, and tests.
2. Report whether the workspace really is empty.
3. Record primary approach: Proxy Security Gateway.
4. Write scope, assumptions, risks, unsupported cases, and acceptance goals.
5. Create the phase tracker.

Deliverables:
- docs/project_charter.md
- docs/assumptions_and_risks.md
- docs/phase_status.md
- docs/blueprint.md (verbatim copy of this blueprint, so every agent reads the
  same file) [v2.1]
- CLAUDE.md and AGENTS.md at the repo root: short rules distilled from
  Section 13 (one phase per task, stop at gate, never invent metrics, never log
  raw content, how to run tests). Claude Code reads CLAUDE.md automatically;
  other agents read AGENTS.md. [v2.1]

Exit gate:
Owner reviews the scope; no application code is written in this phase.

----------------------------------------------------------------------
PHASE 1 — REPOSITORY AND DEVELOPMENT FOUNDATION
----------------------------------------------------------------------

Goal:
Create a reproducible and testable codebase.

Tasks:
1. Initialize Git only if needed.
2. Create Python environment and pinned dependencies.
3. Add package structure, settings validation, logging configuration, .gitignore,
   .env.example, README, and pytest configuration.
4. Add formatting/lint configuration if useful; keep it minimal.
5. Add tests for configuration validation and secret redaction.
6. Add local run/test commands.

Suggested initial structure:
  argus-ai/
    README.md
    .gitignore
    .env.example
    pyproject.toml
    docs/
    src/argus_ai/
      __init__.py
      config.py
      logging_config.py
    tests/
    scripts/

Exit gate:
Clean setup instructions work; tests pass; secrets are ignored; no app-specific
feature is implemented prematurely.

----------------------------------------------------------------------
PHASE 2 — CONTROLLED DESTINATION AND RECEIPT LOG
----------------------------------------------------------------------

Goal:
Create independent evidence for actual request receipt.

Tasks:
1. Build a local HTTP destination simulator.
2. Add a test endpoint accepting synthetic requests.
3. Assign a unique request ID to each test.
4. Record receipt metadata/hash only; avoid storing raw payload unnecessarily.
5. Add receipt lookup and test-only reset/cleanup.
6. Ensure reset is disabled outside test mode.
7. Add tests for direct receipt and absent receipt.
8. [v2.1] Add a health endpoint and a positive-control helper: before any test
   asserts "receipt absent", it must prove the destination was alive and
   received a control request, and must wait a bounded settle time (polling)
   so a slow or crashed destination cannot masquerade as "blocked".

Exit gate:
Direct test request appears in the destination receipt log; receipt lookup is
independent from proxy/dashboard data.

----------------------------------------------------------------------
PHASE 3 — SCHEMAS AND ANALYSIS API
----------------------------------------------------------------------

Goal:
Define stable contracts before implementing agents.

Tasks:
1. Add Pydantic schemas for normalized events, findings, agent results,
   analysis response, and enforcement result.
2. Add FastAPI health/readiness routes.
3. Add an analysis endpoint returning a clearly marked placeholder.
4. Validate input fields, sizes, types, and allowed metadata.
5. Add correlation IDs and schema versioning where appropriate.
6. Test valid/invalid requests and error responses.
7. [v2.1] Fix the final names of the inspection_status, enforcement_status and
   decision enums here (including forwarded_with_warning and the precise
   meaning of analysis_unavailable). Later phases implement behavior for them
   but must not rename them.
8. [v2.1] Add the transient inspectable_content field with tests proving it is
   absent from logs, repr, error messages, and any serialized/stored form.
9. [v2.1] Require the shared-secret header on the analysis endpoint; test
   rejection without it.

Exit gate:
API starts; schemas are documented; invalid inputs fail predictably; tests pass.

----------------------------------------------------------------------
PHASE 4 — DETECTOR LIBRARY AND POLICY CONFIGURATION
----------------------------------------------------------------------

Goal:
Build deterministic, auditable primitives used by the agents.

Tasks:
1. Add synthetic test-secret patterns, synthetic identifiers, email patterns,
   and explicit test marker detection.
2. Return structured findings with rule ID, category, severity, confidence,
   evidence offsets/redaction, and detector source/version.
3. Add policy config with validated rule schema.
4. Add destination categories using local allow/restrict/deny configuration.
5. Define mandatory rule precedence and default behavior for missing inspection.
6. Add benign negative examples and false-positive tests.
7. Add configuration validation and invalid-policy tests.
8. [v2.1] Encode the Decision Precedence Table (Section 5) and the per-status
   inspection policy in config schema; invalid/incomplete tables fail loudly.
9. [v2.1] Add ReDoS/adversarial-input timing tests for every detector pattern.
10. [v2.1] Create the evaluation dataset skeleton now with a frozen held-out
    split that detector authors do not look at while tuning (see Phase 20).
11. [v2.1] Start docs/threat_model.md and docs/policies.md.

Exit gate:
Detectors and policy tests pass; results are deterministic; mandatory rules
cannot be overridden.

----------------------------------------------------------------------
PHASE 5 — IMPLEMENT CONTENT INSPECTION AGENT
----------------------------------------------------------------------

Goal:
Implement the first concrete agent using the common agent contract.

Tasks:
1. Implement the Content Inspection Agent as a separate module.
2. Accept only validated content and inspection status (content arrives via the
   transient in-memory field; it is never persisted or logged).
3. Run deterministic detectors.
4. Return typed AgentResult with findings and limitations.
5. Mark skipped/unavailable when content cannot be inspected.
6. Add timeout, output-size, and exception handling.
7. Add unit tests for synthetic secrets, benign text, empty text, and unavailable
   content.
8. Add provenance/version metadata.

Exit gate:
Agent tests pass; raw sensitive content is not logged; unavailable content is
never described as clean.

----------------------------------------------------------------------
PHASE 6 — IMPLEMENT DESTINATION TRUST AND POLICY AGENTS
----------------------------------------------------------------------

Goal:
Add two separate agents with explicit responsibilities.

Tasks:
1. Implement Destination Trust/Context Agent using local configured destination
   classes only.
2. Return category, evidence source, and unknown state when no rule applies.
3. Implement Policy Evaluation Agent using findings, destination category,
   event metadata, and versioned policy.
4. Return matched rules, mandatory actions, and reason codes.
5. Validate configuration before serving requests.
6. Add tests for approved, restricted, unknown, and prohibited destinations;
   policy conflicts; invalid config; and mandatory block precedence.

Exit gate:
Both agents satisfy the common contract; unknown is not mislabelled malicious;
policy results are deterministic and tested.

----------------------------------------------------------------------
PHASE 7 — RISK ASSESSMENT AND EXPLANATION AGENTS
----------------------------------------------------------------------

Goal:
Implement transparent risk and explanation components before orchestration.

Tasks:
1. Write a documented 0–100 scoring rubric with explicit feature contributions.
2. Implement Risk Assessment Agent returning score, level, contributions, and
   limitations.
3. Keep score distinct from policy decision.
4. Implement a template-based Explanation Agent from structured evidence.
5. Require explanations to cite actual rule/signal IDs.
6. Add boundary, conflicting-signal, missing-data, and no-evidence tests.
7. Ensure explanation failures have a deterministic fallback.

Exit gate:
Scores are deterministic; explanations cannot invent findings; mandatory policy
rules remain authoritative.

----------------------------------------------------------------------
PHASE 8 — ORCHESTRATOR AND DETERMINISTIC DECISION ENGINE
----------------------------------------------------------------------

Goal:
Make the agent system a real, coordinated workflow.

Tasks:
1. Implement the Orchestrator with a fixed agent registry. [v2.1] Optional agents
   (Behavior, LLM-assisted) are registered as not_configured until their phase
   and are recorded as skipped, never silently absent.
2. Define execution order and safe concurrency only for independent agents.
3. Propagate correlation IDs and per-agent time budgets.
4. Validate all agent outputs against schemas.
5. Record completed/skipped/failed/timed-out statuses and latencies.
6. Implement bounded error handling and deterministic fallback behavior.
7. Implement the final Decision Engine with ALLOW/WARN/BLOCK/ESCALATE.
8. Make mandatory policy actions override score and LLM signals.
8a. [v2.1] Implement the Decision Precedence Table (Section 5) exactly, with
    table-driven tests covering every row and every row-interaction (e.g.
    mandatory BLOCK + failed agent; metadata_only + unknown destination;
    risk_score null).
8b. [v2.1] Run CPU-bound agents in worker threads/processes so per-agent
    timeouts are enforceable; test with a deliberately slow fake agent.
9. Return analysis completeness and inspection status explicitly.
10. Add end-to-end orchestrator tests with fake agent failures.

Exit gate:
One analysis request produces a stable structured response; agent failures are
visible; no agent can directly enforce or override mandatory policy.

----------------------------------------------------------------------
PHASE 9 — ANALYSIS API END-TO-END TESTS
----------------------------------------------------------------------

Goal:
Prove the complete analysis system before proxy integration.

Tasks:
1. Connect FastAPI endpoint to orchestrator.
2. Test safe, prohibited, ambiguous, unknown-destination, and uninspectable
   events.
3. Test malformed input, timeout, failed agent, and missing provider.
4. Assert decision, findings, rule IDs, risk contributions, explanation, and
   statuses.
5. Ensure no real external LLM call is required for tests.

Exit gate:
All analysis tests pass; API output is stable and documented; no proxy blocking
claim is made yet.

----------------------------------------------------------------------
PHASE 10 — MINIMAL MITMPROXY ADAPTER
----------------------------------------------------------------------

Goal:
Integrate proxy plumbing and prove safe forwarding.

Tasks:
1. Create a thin mitmproxy adapter with lifecycle-safe hooks.
2. Configure only the explicit local test client.
3. Forward supported safe requests to the controlled destination.
4. Add correlation IDs and request lifecycle logging.
5. Handle proxy startup/shutdown and upstream errors.
6. Document local test-client proxy settings and certificate requirements.
7. Do not intercept unrelated traffic.

Exit gate:
Safe request passes through proxy and appears in destination receipts; logs
correlate; service can start and stop cleanly.

----------------------------------------------------------------------
PHASE 11 — PROXY ENFORCEMENT AND FAILURE POLICY
----------------------------------------------------------------------

Goal:
Connect analysis results to actual network forwarding decisions.

Tasks:
1. Normalize supported request data in proxy adapter.
2. Call analysis API with strict timeout.
3. Forward on ALLOW; block before forwarding on BLOCK.
4. Implement and document actual WARN/ESCALATE behavior.
5. Configure fail-open/fail-closed behavior explicitly.
6. Record policy decision and enforcement result separately in an append-only,
   sanitized JSONL enforcement log. [v2.1] The database does not exist until
   Phase 14; Phase 14 replaces/imports this log. Do not claim "audit database"
   evidence before then.
6a. [v2.1] Apply a hard request body-size cap and defined behavior now (full
    status handling is refined in Phase 12).
6b. [v2.1] Use an async analysis call, the shared-secret header, and verify the
    proxy log has an entry for every test request ID (bypass detection).
6c. [v2.1] Owner confirms WARN/ESCALATE defaults (Section 8) before coding.
7. Handle invalid API responses, API outage, timeout, and proxy errors.
8. Add integration tests using unique request IDs and destination receipt lookup.

Mandatory tests:
- Safe request: decision ALLOW, enforcement forwarded, destination receipt exists.
- Prohibited request: decision BLOCK, enforcement blocked, destination receipt
  does not exist.
- Analysis API failure: configured failure policy is followed and recorded.
- Invalid analysis response: no silent forwarding as if the request passed.
- [v2.1] WARN request: forwarded_with_warning and receipt exists; ESCALATE
  request: escalated and receipt absent (with positive control).
- [v2.1] Absence assertions only pass after the Phase 2 positive-control check.

Exit gate:
All mandatory tests pass. Independent destination receipts prove non-receipt
of blocked content.

----------------------------------------------------------------------
PHASE 12 — INSPECTION STATUS, LIMITS, AND ROBUST REQUEST HANDLING
----------------------------------------------------------------------

Goal:
Represent exactly what the proxy can and cannot inspect.

Tasks:
1. Classify method, scheme, content type, destination, and body availability.
2. Implement classification logic for the inspection statuses (enum names fixed
   in Phase 3): inspected, metadata_only, unsupported_content_type,
   unsupported_protocol, body_too_large, extraction_failed, not_attempted,
   analysis_unavailable.
3. Add body-size and processing-time limits.
4. Handle malformed, compressed, empty, and streaming request bodies as
   supported by the chosen implementation; otherwise mark unsupported.
5. Test HTTP body inspection separately from HTTPS CONNECT metadata.
6. Ensure uninspectable content cannot be labelled “inspected and safe”.
7. Document supported request surfaces and limitations.

Exit gate:
Every test case has an accurate inspection status; unsupported traffic is
visible; limits and behavior are documented.

----------------------------------------------------------------------
PHASE 13 — PDF AND DOCX INSPECTION
----------------------------------------------------------------------

Goal:
Inspect a limited, explicitly supported document set.

Tasks:
1. Add PyMuPDF for PDF and python-docx for DOCX.
2. Enforce file size, extracted-text size, and timeout limits. [v2.1] Run
   extraction in an isolated subprocess with CPU/memory/time limits; an
   in-process thread cannot be killed if PyMuPDF or python-docx hangs.
2a. [v2.1] Parse multipart/form-data uploads in the proxy adapter (mitmproxy
    exposes multipart parsing) and extract file parts; handle multiple files
    and nested/oversized parts with defined statuses.
2b. [v2.1] Detect file type by magic bytes, not by extension or declared
    Content-Type; mismatches are recorded as unsupported_content_type.
2c. [v2.1] DOCX is a ZIP: cap uncompressed size, entry count, and compression
    ratio (zip-bomb defence). Apply analogous limits to PDF page count and
    embedded objects.
3. Handle encrypted, malformed, empty, scanned, and unsupported files.
4. Apply the Content Inspection Agent to extracted text.
5. Do not add OCR unless separately approved and tested.
6. Avoid retaining original files or full extracted text by default.
7. Create synthetic sensitive and benign test files.
8. [v2.1] Test a marker split across pages/runs/table cells, text in headers
   and footers, and a file whose name or metadata contains the marker.
9. [v2.1] Test a zip bomb and a corrupted PDF: they must end in
   extraction_failed/limit statuses without hanging the proxy.

Exit gate:
PDF/DOCX positive and negative tests pass; extraction failures are recorded;
unsupported/scanned cases are not falsely reported as inspected.

----------------------------------------------------------------------
PHASE 14 — AUDIT DATABASE AND EVENT QUERY API
----------------------------------------------------------------------

Goal:
Persist event, agent, decision, and enforcement history.

Tasks:
1. Add PostgreSQL persistence, SQLAlchemy models, and Alembic migrations.
2. Keep repository/data-access code separate from agents and proxy.
3. Add tables for events, agent_runs, findings, policy_decisions,
   enforcement_results, policy_versions, destination_categories (names match
   Section 7).
4. Add indexes on event ID, correlation ID, timestamp, decision, and enforcement.
5. Add pagination and filters to event retrieval API.
6. Store timestamps in UTC.
7. Store minimum necessary metadata; avoid raw content by default.
8. Add retention/deletion rules for test data.
9. Test migrations, persistence across restart, query behavior, and DB failure.
10. [v2.1] Add docker-compose.yml for local PostgreSQL only (no other services
    required for core development).
11. [v2.1] Import/replace the Phase 11 JSONL enforcement log and extend the
    correlation-ID integration test to include the audit row.

Exit gate:
Events survive restart; schema migrations are repeatable; decision, inspection,
and enforcement are stored separately; DB failure is visible.

----------------------------------------------------------------------
PHASE 15 — BEHAVIOR / INSIDER-RISK AGENT
----------------------------------------------------------------------

Goal:
Add limited behavioral context after there is a reliable audit history.

Tasks:
1. Define authorized pseudonymous session identity and retention constraints.
2. Aggregate counts over configurable time windows.
3. Add signals such as repeated sensitive attempts, repeated blocked attempts,
   restricted-destination frequency, and simple frequency deviation.
4. Make the agent return insufficient_history when evidence is unavailable.
5. Do not introduce ML anomaly detection without a labelled evaluation set.
6. Add synthetic multi-event scenarios and tests.
7. Verify behavior signals affect risk score only through documented inputs.
8. Keep policy precedence deterministic.

Exit gate:
Signals are reproducible and explainable; missing history is not treated as
normal behavior; no unsupported user-surveillance claims are made.

----------------------------------------------------------------------
PHASE 16 — OPTIONAL LLM PROVIDER AND AI-ASSISTED AGENT CAPABILITIES
----------------------------------------------------------------------

Goal:
Add AI assistance without making security enforcement dependent on an LLM.

Tasks:
1. Define a provider interface independent of a specific vendor.
2. Add configuration for provider/model, timeouts, token/output limits, and
   disabled-by-default behavior if no credentials are configured.
3. Implement a mock provider for deterministic tests.
4. Add AI-assisted semantic classification only as a supplemental signal.
5. Optionally add LLM paraphrasing of structured explanations.
6. Pass minimum necessary, redacted input only; do not transmit raw payloads by
   default.
7. Validate JSON/schema output and reject malformed or oversized responses.
8. Treat inspected user content as untrusted data; defend against prompt
   injection by separating content from instructions and not giving the model
   enforcement tools.
9. Add provider timeout, outage, malformed response, refusal, and injection tests.
10. Record provider/model version and latency when used.
11. Ensure mandatory deterministic rules still run when provider is unavailable.
12. Compare baseline deterministic results with the AI-assisted mode.

Exit gate:
The project runs and passes tests without a provider key; AI-assisted mode is
optional; model output cannot override mandatory policy; evaluation reports
measured benefit or documents no benefit.

----------------------------------------------------------------------
PHASE 17 — ADMINISTRATOR DASHBOARD
----------------------------------------------------------------------

Goal:
Expose actual event and agent results in a useful reviewer-facing interface.

Tasks:
1. Build React + TypeScript + Vite dashboard.
2. Add pages/views for overview, event list, event details, policy rules, and
   system status.
3. Show decisions, risk scores, inspection status, agent statuses, matched
   rules, explanations, and enforcement outcomes.
4. Show when an agent failed, timed out, or was skipped.
5. Provide filters and pagination.
6. Add loading, empty, and error states.
7. Avoid fake seed data in the real dashboard.
8. Never show raw prompt/file content by default.
9. Add authentication/authorization if dashboard is reachable beyond localhost.
10. Keep dashboard API configuration in environment variables.

Exit gate:
Dashboard uses persisted real events; event details match the database;
blocked status is not confused with enforcement success; sensitive content is
redacted.

----------------------------------------------------------------------
PHASE 18 — POLICY MANAGEMENT AND ADMIN SAFETY
----------------------------------------------------------------------

Goal:
Make policy configuration manageable without introducing unsafe dynamic code.

Tasks:
1. Extend the Phase 4 policy schema (do not redefine it) with versioning,
   validation, and an activation workflow.
2. Support a limited set of declarative conditions and actions.
3. Reject unknown operators, malformed rules, and unsafe expressions.
4. Record policy version used for every decision.
5. Restrict policy changes to authorized administrators if auth is enabled.
6. Keep an immutable audit entry for policy activation/deactivation.
7. Add tests for precedence, invalid policies, version changes, and rollback.
8. Do not execute policy code or expressions from untrusted inputs.

Exit gate:
Policy changes are validated, versioned, auditable, and cannot silently disable
mandatory safeguards.

----------------------------------------------------------------------
PHASE 19 — AUTHORIZED TLS-INSPECTION FEASIBILITY LAB
----------------------------------------------------------------------

Goal:
Test body inspection for HTTPS only in an explicitly authorized lab.

Tasks:
1. Document ordinary CONNECT visibility limitations.
2. Use a dedicated test client, local/test destination, and test CA controlled by
   the project owner.
3. Configure client trust explicitly and verify body visibility.
4. Test safe and prohibited synthetic requests with destination receipts.
5. Test certificate errors, upstream failures, and shutdown.
6. Never bypass pinning or intercept third-party traffic without authorization.
7. Document exactly which client/protocol/configuration was tested.
8. If infeasible within project constraints, document the limitation and retain
   the proven supported HTTP path.

Exit gate:
Evidence supports only the exact configuration tested; unsupported protocols
and applications are listed honestly.

----------------------------------------------------------------------
PHASE 20 — EVALUATION, HARDENING, AND PROJECT FREEZE
----------------------------------------------------------------------

Goal:
Produce a reproducible, evidence-based final-year demonstration.

Tasks:
1. Create a versioned synthetic evaluation dataset with expected labels.
   [v2.1] Detectors tested only on the markers they were written for will score
   ~100% trivially. Include (a) the frozen held-out split from Phase 4,
   (b) adversarial variants: case/spacing changes, split or encoded markers
   (base64, URL-encoding, unicode lookalikes), near-miss benign strings, and
   benign text containing similar words, and (c) a clear statement in
   docs/evaluation.md that results describe a small synthetic set, not
   real-world DLP accuracy. Report per-category and per-variant results.
2. Measure precision, recall, F1, false-positive rate, false-negative rate,
   analysis latency, proxy overhead, enforcement success, inspection coverage,
   unsupported/uninspected rate, extraction success, and agent failure rates.
3. State sample sizes, definitions, environment, and test method.
4. Compare deterministic baseline with AI-assisted mode if implemented.
5. Test API/database failures, malformed payloads, oversized bodies, and
   provider outages.
6. Review secret handling, request limits, error messages, dashboard access,
   retention, and dependency vulnerabilities.
7. Run all unit, API, integration, and end-to-end tests.
8. Verify clean installation from documentation.
9. Update architecture, sequence, deployment, and data-flow diagrams to match
   the actual implementation.
10. Write setup, configuration, run, test, demo, troubleshooting, and limitation
    instructions.
11. Freeze features before the final demonstration; prioritize defect fixes.
12. Do not invent results or imply production readiness from synthetic tests.

Exit gate:
A clean environment can run the project; safe forwarding and blocked non-receipt
are demonstrated; multi-agent results are visible and validated; measured
evaluation is reproducible; known limitations are explicit.

========================================================================
10. REPOSITORY STRUCTURE AT COMPLETION
========================================================================

Suggested structure; agents may adjust it only with a documented reason:

argus-ai/
  README.md
  .gitignore
  .env.example
  pyproject.toml
  docker-compose.yml
  docs/
    project_charter.md
    assumptions_and_risks.md
    phase_status.md
    architecture.md
    data_flow.md
    threat_model.md
    policies.md
    supported_traffic.md
    setup.md
    testing.md
    evaluation.md
    limitations.md
    demo_script.md
  src/
    argus_ai/
      __init__.py
      config.py
      logging_config.py
      api/
        app.py
        routes_health.py
        routes_analysis.py
        routes_events.py
        schemas.py
      proxy/
        addon.py
        request_classifier.py
        enforcement.py
        correlation.py
      core/
        normalized_event.py
        findings.py
        decisions.py
        policy_types.py
      agents/
        base.py
        content_inspection.py
        destination_trust.py
        policy_evaluation.py
        behavior_risk.py
        risk_assessment.py
        explanation.py
        orchestrator.py
        result_schemas.py
      detection/
        registry.py
        patterns.py
        redaction.py
      policies/
        loader.py
        validator.py
        evaluator.py
        defaults.yaml
      risk/
        scoring.py
        levels.py
      explanations/
        templates.py
        validation.py
      llm/
        base_provider.py
        mock_provider.py
        configured_provider.py
        schemas.py
      extraction/
        base.py
        pdf.py
        docx.py
        limits.py
      audit/
        models.py
        repository.py
        service.py
        migrations/
      destination_simulator/
        app.py
        receipt_store.py
      evaluation/
        dataset.py
        metrics.py
        runner.py
  frontend/
    package.json
    src/
      api/
      components/
      pages/
      types/
  tests/
    unit/
    api/
    integration/
    proxy/
    security/
    evaluation/
    fixtures/
  scripts/
    run_api
    run_proxy
    run_destination
    run_tests
    run_evaluation

Do not create all empty modules at Phase 1. Add files as the phase requires them.

DOCUMENT OWNERSHIP BY PHASE [v2.1] (docs listed above had no owner in v2.0)
  project_charter, assumptions_and_risks, phase_status, blueprint copy: Phase 0
  setup.md, testing.md: Phase 1, updated by every phase that changes commands
  threat_model.md, policies.md: Phase 4 (policies.md extended in Phase 18)
  architecture.md, data_flow.md: Phase 3, updated whenever flow changes
  supported_traffic.md: Phase 12 (extended in Phases 13 and 19)
  limitations.md: continuous; every phase appends what it does NOT support
  evaluation.md, demo_script.md: Phase 20

========================================================================
11. SECURITY, PRIVACY, AND RELIABILITY REQUIREMENTS
========================================================================

[ ] Synthetic data is the default.
[ ] Secrets are environment-provided and ignored by Git.
[ ] Raw request content is not logged by default.
[ ] Cookies, authorization headers, passwords, and tokens are excluded/redacted.
[ ] Request size, extraction size, output size, and timeouts are bounded.
[ ] Agent results are schema-validated.
[ ] Agent execution budget and count are bounded.
[ ] No arbitrary tools or shell execution are available to agents.
[ ] Prompt injection in inspected content is treated as untrusted content.
[ ] LLM calls receive only minimum necessary redacted content.
[ ] LLM output cannot make the final security decision.
[ ] Mandatory policy rules cannot be overridden.
[ ] Uninspected content is never described as inspected and safe.
[ ] Enforcement outcome is recorded separately from policy decision.
[ ] Proxy is bound locally by default.
[ ] Interception occurs only with explicit authorization.
[ ] Unsupported protocols and content types are documented.
[ ] Database errors and agent failures are visible.
[ ] Policy changes are validated and audited.
[ ] Dashboard avoids raw sensitive evidence by default.
[ ] Retention/deletion behavior is documented.
[ ] Fail-open/fail-closed behavior is explicit and tested.
[ ] No success claim depends only on a dashboard label.
[ ] [v2.1] Analysis and events APIs require a shared secret and bind locally.
[ ] [v2.1] Regex detectors are ReDoS-safe and have adversarial timing tests.
[ ] [v2.1] Decompression, zip, PDF and multipart limits are enforced and tested.
[ ] [v2.1] Transient inspectable content never appears in logs, DB, or errors.

========================================================================
12. TESTING AND EVALUATION PLAN
========================================================================

UNIT TESTS
- detector positive and negative cases;
- redaction of synthetic secrets;
- policy precedence and invalid policies;
- destination category behavior;
- risk scoring boundaries and contributions;
- explanation grounding and fallback;
- each agent's input/output schema;
- agent timeout, failure, and skipped status;
- orchestrator result validation;
- extraction limits and errors;
- settings validation.

API TESTS
- health/readiness;
- valid/invalid normalized events;
- request-size limits;
- analysis result and reason codes;
- unavailable content;
- failed/timed-out agents;
- database outage and retrieval;
- provider outage and malformed provider response.

PROXY INTEGRATION TESTS
1. Safe synthetic HTTP request -> forwarded -> receipt exists.
2. Prohibited synthetic HTTP request -> blocked -> receipt absent.
3. Correlation ID matches proxy log, analysis result, enforcement log, and receipt
   query. [v2.1] The audit-database row is added to this test in Phase 14.
4. Analysis timeout follows configured failure behavior.
5. Invalid analysis response does not silently become ALLOW.
6. Unsupported content receives accurate status.
7. Oversized request follows documented behavior.
8. HTTPS CONNECT is not represented as body-inspected unless the controlled
   TLS lab has actually made the body available.
9. [v2.1] Non-receipt is asserted only after a positive control proves the
   destination was reachable (Phase 2 helper).
10. [v2.1] A client that bypasses the proxy is detected (every test request ID
    must appear in the proxy log).
11. [v2.1] WARN is forwarded-with-warning and ESCALATE is held, each verified
    against destination receipts.

AGENT SYSTEM TESTS
- all required agents return schema-valid outputs;
- failed agent is marked failed, not treated as clean;
- mandatory policy overrides low risk score;
- LLM provider failure falls back safely;
- explanation does not invent evidence;
- prompt-injection-like content cannot alter agent instructions or policy;
- orchestration is bounded and has no infinite retry/loop;
- AI-assisted and deterministic baseline can be compared.
- [v2.1] every row of the Decision Precedence Table has a test;
- [v2.1] a deliberately slow agent is actually stopped by its timeout;
- [v2.1] ReDoS-style inputs finish within the detector time budget.

PERSISTENCE/UI TESTS
- event survives restart;
- event query filtering/pagination;
- correct linkage of agent findings and enforcement results;
- dashboard renders real stored values;
- redaction is preserved through API and UI;
- admin policy changes are audited.

EVALUATION METRICS
- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = harmonic mean of precision and recall
- False-positive rate and false-negative rate
- Median and p95 analysis latency
- Proxy forwarding/blocking success rate
- Enforcement success verified through destination receipts
- Inspection coverage and unsupported/uninspected rate
- Document extraction success by file type
- Agent completion, failure, and timeout rates

Report test-set size, labels, environment, and limitations. Do not invent
numbers. Small synthetic tests establish prototype behavior, not production
effectiveness.

========================================================================
13. CODING-AGENT OPERATING PROTOCOL
========================================================================

For every task, the coding agent must:
1. Inspect workspace and current Git status.
2. Read this blueprint and docs/phase_status.md.
3. State the assigned phase and exit gate.
4. List files it intends to create/change.
5. Implement only that phase.
6. Add tests for the new behavior.
7. Run tests and report exact commands/results.
8. Update phase status and documentation.
9. Report changed files, dependencies, limitations, and security impact.
10. Stop and wait for owner review.

Additional operating rules [v2.1]:
- The blueprint lives at docs/blueprint.md. Agents read Sections 1-3, the
  sections their phase references, and the phase entry; they do not need to
  re-read the whole file each task (keeps context small and focused).
- Work on one Git branch per phase (phase-NN-name); owner merges after review
  and tags the merge (e.g. phase-05-done) so any phase can be rolled back.
- Every handoff report uses the same template: phase/gate, files changed,
  commands run + real output, tests added, deviations from blueprint (with
  reason), limitations, security impact, gate met yes/no.
- If an agent believes the blueprint is wrong, it states the issue and proposes
  an edit to docs/blueprint.md for owner approval instead of silently deviating.
- CLAUDE.md/AGENTS.md carry the short rules; they must not contradict this file.

Agents must not:
- implement all phases in one pass;
- silently change the architecture;
- remove existing files without approval;
- skip tests;
- claim test success without running tests;
- make up metrics;
- log raw sensitive data;
- call external LLMs during tests by default;
- claim HTTPS body inspection without proof;
- treat an API decision as proof of proxy enforcement;
- proceed to the next phase automatically.

If a test fails, report it and fix the current phase before proceeding. If
blocked, ask one specific question or document the blocker; do not redesign
the project without approval.

========================================================================
14. CODING-AGENT PROMPT TEMPLATES
========================================================================

PHASE 0 PROMPT
“You are implementing Phase 0 of ARGUS AI. Inspect the actual workspace,
repository status, files, runtimes, and existing documentation. Do not write
application logic. Create the project charter, assumptions/risks register, and
phase tracker. The selected primary approach is the Proxy Security Gateway.
The architecture must keep agents and analysis logic modular, but do not
implement another integration approach. Report the actual baseline and stop
for review.”

GENERAL PHASE PROMPT
“You are implementing Phase [N] — [NAME] of ARGUS AI using docs/blueprint.md
(read Sections 1-3, the sections this phase references, and this phase's entry). First inspect the workspace, Git status, existing
files, phase tracker, and tests. State the current condition and list planned
file changes before coding. Implement only this phase and its exit gate. Keep
agent contracts typed, orchestration bounded, mandatory policy deterministic,
and proxy enforcement distinct from analysis decisions. Add relevant tests,
run them, report exact commands and real results, update phase_status.md, and
stop. Do not begin the next phase. Finish with changed files, dependencies,
test evidence, limitations, security implications, and whether the exit gate
is met.”

AGENT IMPLEMENTATION PROMPT
“Implement only the agent(s) assigned to this phase using the shared base
contract and Pydantic schemas. Each agent must return structured findings,
status, reason codes, limitations, and provenance. Add positive, negative,
missing-input, malformed-output, timeout, and failure tests as relevant. Do
not let agents enforce network actions or override mandatory policy. Do not
call an external LLM in automated tests. Stop at the phase gate.”

PROXY ENFORCEMENT PROMPT
“Implement proxy enforcement for the supported controlled test path only.
Test with unique synthetic request IDs. Prove a safe request reaches the
controlled destination and a prohibited request does not appear in its
independent receipt log. Record policy decision and enforcement outcome
separately. Do not claim success based only on a proxy response or dashboard.
Test analysis-service failure and report actual results.”

========================================================================
15. FINAL DEMONSTRATION SCRIPT
========================================================================

Preparation:
1. Start the database.
2. Start the controlled destination simulator.
3. Start the analysis API.
4. Start the proxy with the documented local configuration.
5. Start the dashboard.
6. Verify health/readiness checks.
7. Clear test receipts only through test-mode reset.
8. Use unique synthetic request IDs.

Demo A — Safe request:
1. Send benign synthetic text through the configured proxy.
2. Show Content Inspection Agent output with no prohibited finding.
3. Show destination classification and policy result.
4. Show final ALLOW decision.
5. Show enforcement status forwarded.
6. Query the destination receipt log and show the request ID exists.
7. Show the persisted event in the dashboard.

Demo B — Prohibited request:
1. Send a synthetic prohibited marker through the same proxy.
2. Show the Content Inspection Agent finding and rule ID.
3. Show the Policy Evaluation Agent's matched mandatory rule.
4. Show risk score and evidence-grounded explanation.
5. Show final BLOCK decision.
6. Show enforcement status blocked.
7. Query destination receipts and show the request ID is absent.
8. Show the audit event and linked agent findings in the dashboard.

Demo C — Agent/provider failure:
1. Simulate a failed optional agent or unavailable provider.
2. Show that the failure is recorded.
3. Show deterministic mandatory rules still execute.
4. Show configured behavior for incomplete analysis.

Demo D — Uninspectable traffic:
1. Use a test case where body content is not available.
2. Show metadata_only or the applicable unsupported status.
3. Explain the documented limitation; do not claim content was scanned.

Demo E — Document:
1. Upload a synthetic PDF or DOCX containing a test marker through the supported
   test path.
2. Show extraction and detection evidence.
3. Show actual enforcement and destination receipt evidence.

Only demonstrate scenarios that the implementation and test results actually
support. Never stage fabricated logs as real evidence.

========================================================================
16. DEFINITION OF DONE
========================================================================

ARGUS AI is ready for final review when all applicable criteria below are met:

[ ] Repository is reproducible from documented setup instructions.
[ ] Proxy Security Gateway is the implemented primary integration.
[ ] Controlled destination provides independent receipt logs.
[ ] Shared analysis API uses validated typed contracts.
[ ] Content Inspection Agent is implemented and tested.
[ ] Destination Trust/Context Agent is implemented and tested.
[ ] Policy Evaluation Agent is implemented and tested.
[ ] Risk Assessment Agent is implemented and tested.
[ ] Explanation Agent is implemented and tested.
[ ] Orchestrator validates, sequences, times out, and records agent results.
[ ] Deterministic Decision Engine is the final authority.
[ ] Behavior/Insider-Risk Agent is implemented or explicitly documented as
    excluded with the reason and impact.
[ ] Optional AI-assisted mode has a provider abstraction, mock tests, safe
    failure behavior, and measured comparison if included.
[ ] Safe request is forwarded and destination receipt exists.
[ ] Prohibited request is blocked and destination receipt is absent.
[ ] Decision, inspection status, and enforcement outcome are distinct.
[ ] PDF/DOCX support is tested for declared cases.
[ ] Audit persistence and event queries work.
[ ] Dashboard shows actual persisted data and redacts sensitive content.
[ ] Policy versions and changes are auditable if policy management is enabled.
[ ] HTTPS/TLS inspection claims match actual tested configuration.
[ ] Security/privacy requirements are reviewed.
[ ] All automated tests have recorded outcomes.
[ ] Evaluation metrics are measured and reproducible.
[ ] Documentation and diagrams match the real implementation.
[ ] Known limitations and unsupported cases are explicit.
[ ] Final demo can be run from a clean setup.
[ ] [v2.1] Decision Precedence Table is implemented and every row is tested.
[ ] [v2.1] All Tier 1 phases are complete; every Tier 2/3 phase is either
    complete or documented as excluded (reason + impact), with the matching
    demo scenarios marked excluded.

END OF BLUEPRINT
