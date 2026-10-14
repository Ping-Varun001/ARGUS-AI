# CLAUDE.md — Coding-Agent Operating Protocol

This file defines the mandatory operating protocol for Claude Code and all AI coding assistants working on **ARGUS AI**. These rules are distilled from Section 13 of the authoritative blueprint (`docs/blueprint.md`) and must be strictly followed.

---

## 1. Core Operating Principles
1. **Source of Truth**: `docs/blueprint.md` is the single authoritative blueprint. For any task, read Sections 1–3, the specific sections referenced by the phase, and the phase entry itself. Do not deviate without explicit Project Owner approval.
2. **One Phase per Task**: Implement ONLY the assigned phase and stop at its exit gate. Never start subsequent phases automatically.
3. **Git Branching Strategy**: Work strictly on a dedicated Git branch named `phase-NN-short-name` (e.g., `phase-01-repo-foundation`). Only the Project Owner merges and tags (e.g., `phase-01-done`).
4. **Preserve Existing Work**: Do not delete, overwrite, or refactor existing code, tests, or documentation without explicit approval.
5. **No Empty Future Files**: Add dependencies and files only when the current phase requires them. Do not create placeholder empty modules for future phases.

---

## 2. Before Coding Checklist
Before writing or modifying any code:
1. Inspect Git status, branch, tracker (`docs/phase_status.md`), existing files, runtimes, and existing tests.
2. Verify that any required Owner Decisions (D1–D10) for this phase are resolved in `docs/phase_status.md`. If an answer is missing and affects behavior, **STOP and ask** (or mark BLOCKED).
3. Explicitly report the observed baseline, the assigned phase exit gate, and planned file changes.

---

## 3. Architecture and Security Invariants
1. **Single Integration Path**: The ONLY approved proxy integration is `mitmproxy` + Python. Do not build custom proxy engines, browser extensions, or alternative network hooks.
2. **Deterministic Decision Authority**: The Deterministic Decision Engine has final, exclusive authority over `ALLOW`, `WARN`, `BLOCK`, and `ESCALATE`. Mandatory policy rules and inspection status cannot be overridden by risk scores, agent opinions, or LLMs.
3. **Agents Return Evidence Only**: Agents return structured, schema-validated Pydantic findings, reason codes, and limitations. Agents **never** enforce network actions.
4. **Tripartite Status Separation**: Every event records three distinct statuses:
   - `policy_decision`: `ALLOW` | `WARN` | `BLOCK` | `ESCALATE`
   - `inspection_status`: `inspected` | `metadata_only` | `unsupported_content_type` | `unsupported_protocol` | `body_too_large` | `extraction_failed` | `not_attempted` | `analysis_unavailable`
   - `enforcement_status`: `forwarded` | `blocked` | `warning_returned` | `forwarded_with_warning` | `escalated` | `enforcement_failed` | `not_applicable`
5. **Inspection Honesty**: Ordinary HTTPS CONNECT tunnels expose only metadata. Uninspected traffic must NEVER be classified as `inspected` or "safe". Document unsupported protocols (HTTP/3/QUIC, certificate pinning, streaming).
6. **Privacy & Transient Content**:
   - Synthetic data by default.
   - Inspectable content is transient in-memory only; it must never appear in persistent logs, `__repr__`, database rows, error messages, or UI payloads.
   - Passwords, tokens, authorization headers, and cookies must be redacted.
   - Repository must remain completely secret-free.
7. **Offline Automated Tests**: No external live LLM calls during automated unit/integration tests. Use deterministic logic or mock providers.
8. **Enforcement Proof Standard**:
   - Forwarding is proven only when the independent destination receipt log records the request ID.
   - Blocking is proven only when the destination receipt log confirms absence **after** a positive control check verifies destination reachability, followed by bounded settle polling.
   - Every test request ID must appear in proxy logs (verifying no proxy bypass).

---

## 4. After Coding Checklist
After implementing the phase:
1. Run the **FULL** regression test suite plus all newly added tests.
2. Record exact terminal commands executed and actual real output. Never claim test passes without real execution.
3. Never invent metrics, thresholds, or test results.
4. Update `docs/phase_status.md` and any documentation owned by the phase.
5. Provide the structured Handoff Report and **STOP** for Owner review.

---

## 5. Mandatory Handoff Report Template
Every phase handoff must conclude with this report:
```markdown
### Phase Handoff Report: Phase [NN] — [Name]
- **Phase Gate**: [State the exact exit gate and whether it is met: YES / NO]
- **Git Branch**: [e.g. phase-NN-short-name]
- **Baseline LOC**: [LOC before this phase]
- **Changed / Added Files**: [List of relative file paths]
- **Dependencies Added**: [List packages, pinned versions, and purpose]
- **Test Commands & Real Outcomes**:
  - Command: `...`
  - Output / Result: `...`
- **Tests Added**: [List of test cases and files]
- **Deviations from Blueprint**: [None, or describe deviation with explicit rationale]
- **Security & Privacy Impact**: [Sanitization, bounds, secret safety, trust boundaries]
- **Known Limitations**: [What is unsupported or deferred]
- **Results Matrix**: [PASS / FAIL / BLOCKED / NOT TESTED]
- **Exit Gate Met**: [YES / NO]
```
