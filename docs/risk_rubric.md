# ARGUS AI — Risk Scoring Rubric and Threshold Configuration (Owner Decision D4)

> **Document Status**: Normative Specification for Phase 7 (Risk Assessment Agent) and Phase 8 (Decision Engine).  
> **Blueprint Reference**: Section 5 (Agent 5 — Risk Assessment Agent), Section 9 (Phase 7).  
> **Owner Decision D4**: Resolved (Rubric, Level Cutoffs, and Score Invariants).

---

## 1. Overview and Design Principles

The ARGUS AI **Risk Assessment Agent** aggregates validated findings from upstream agents into a transparent, explainable 0–100 composite risk score and categorical risk level.

### Core Principles
1. **Deterministic and Transparent**: Every point in the composite score is explicitly accounted for by a named feature contribution. There are no black-box weights or hidden multipliers.
2. **Score Stays Separate from Policy Decisions**: The risk score is an advisory assessment. It **does not decide network actions**.
3. **Score Alone NEVER Causes `BLOCK`**:
   - An uncalibrated heuristic score must never autonomously reject traffic.
   - A `BLOCK` decision strictly requires an authoritative mandatory policy rule (`POL-MAND-*`) or a fail-closed failure policy.
   - Elevated risk scores can elevate an otherwise permissible request to `WARN` (Medium risk) or `ESCALATE` (High/Critical risk).
4. **Honest Failure Semantics**:
   - If risk assessment fails, times out, or encounters corrupted input, the resulting score is `null` (`None`), **never a fake `0.0`**.
   - Incomplete inspection status (e.g. `metadata_only`, `body_too_large`) adds transparent risk factors and explicit limitation notes; it is **never assumed to be low risk**.

---

## 2. Feature Contribution Weights (0–100 Formula)

The composite risk score is computed as the additive sum of active feature contributions, clamped to the closed interval `[0.0, 100.0]`:

$$\text{Score} = \min\left(100.0, \; \sum \text{Feature Contributions}\right)$$

### 2.1 Content Findings Contributions
When the request body is inspected, sensitive data findings contribute based on sensitivity category and confidence:

| Feature Category | Base Weight | Maximum Cap | Description / Rationale |
|---|---|---|---|
| `synthetic_secret` | +50.0 per finding | 60.0 | High-severity credential exposure (API keys, private tokens). |
| `synthetic_pii` | +30.0 per finding | 45.0 | Sensitive personal/financial identifiers (SSNs, PANs, employee IDs). |
| `email` | +15.0 per finding | 25.0 | Communication identifiers and contact data. |
| `test_marker` (Block) | +50.0 | 50.0 | Explicit test trigger `TEST_POLICY_TRIGGER_BLOCK`. |
| `test_marker` (Escalate) | +30.0 | 30.0 | Explicit test trigger `TEST_POLICY_TRIGGER_ESCALATE`. |
| `test_marker` (Warn) | +15.0 | 15.0 | Explicit test trigger `TEST_POLICY_TRIGGER_WARN`. |
| Uncategorized finding | +10.0 | 20.0 | Generic or custom finding from upstream detectors. |

### 2.2 Destination Trust Context Contributions
The destination classification assigned by the Destination Trust Agent adds contextual risk:

| Destination Class | Weight | Rationale |
|---|---|---|
| `prohibited` | +40.0 | Known malicious or forbidden destination. |
| `unknown` | +20.0 | Unlisted external endpoint; lacks enterprise relationship. |
| `restricted` | +10.0 | Authorized external partner or non-standard corporate service. |
| `approved` | +0.0 | Verified, trusted corporate internal infrastructure. |

### 2.3 Inspection Visibility & Blindspot Contributions
Blindspots and uninspected payloads carry inherent security risk:

| Inspection Status | Weight | Rationale |
|---|---|---|
| `inspected` | +0.0 | Full payload visibility established. |
| `metadata_only` | +15.0 | Blind HTTPS CONNECT tunnel; body contents invisible to proxy. |
| `body_too_large` | +25.0 | Oversized payload exceeding inspection cap; potential exfiltration vector. |
| `extraction_failed` | +25.0 | Malformed or encrypted document parser failure; anomalous payload. |
| `unsupported_content_type` | +15.0 | Unparsed binary/archive payload. |
| `unsupported_protocol` | +15.0 | Protocol bypass (e.g. HTTP/3 QUIC). |
| `not_attempted` | +10.0 | Bypassed inspection. |
| `analysis_unavailable` | N/A | Defer to Failure Policy (D3); score set to `null`. |

### 2.4 Behavioral Signal Contributions (Phase 15, Owner Decision D10)
When an authorized pseudonymous session has sufficient history and exhibits behavioral risk patterns over the configured sliding window:

| Signal ID | Weight | Severity | Description / Rationale |
|---|---|---|---|
| `SIG-BEHAV-BLOCKED-ATTEMPTS` | +20.0 | HIGH | Repeated policy violations / blocked attempts in window (threshold: >= 2). |
| `SIG-BEHAV-SENSITIVE-ATTEMPTS` | +15.0 | HIGH | Repeated transmissions of sensitive findings (secrets/PII) in window (threshold: >= 3). |
| `SIG-BEHAV-RESTRICTED-DEST` | +10.0 | MEDIUM | Repeated access attempts to restricted destinations in window (threshold: >= 3). |
| `SIG-BEHAV-FREQ-DEVIATION` | +10.0 | MEDIUM | Event frequency significantly deviating from simple baseline (observed >= 15 events). |

**Maximum Behavioral Contribution Cap**: +30.0.  
Behavioral contributions alone cannot push clean traffic into Critical risk (score clamped at 30.0 max), and **score alone NEVER causes BLOCK**. Mandatory policies remain unconditionally authoritative.

### 2.5 AI-Assisted Semantic Signal Contributions (Phase 16, Owner Decision D10)
When the optional LLM provider is enabled and semantic analysis detects elevated risk in the minimized context:

| Signal ID | Weight | Severity | Description / Rationale |
|---|---|---|---|
| `SIG-LLM-PROMPT-INJECTION` | +15.0 | HIGH | Prompt injection or system directive override attempt detected inside untrusted content. |
| `SIG-LLM-EXFILTRATION` | +15.0 | HIGH | Semantic pattern indicating covert data exfiltration or reconnaissance. |
| `SIG-LLM-SEMANTIC-RISK` | +10.0 | MEDIUM | Generalized semantic risk pattern identified in request context. |

**Maximum AI Semantic Contribution Cap**: +15.0.  
AI signals are strictly advisory; they provide supplemental context to the risk score but **cannot alter mandatory policies or directly cause network blocking**. Model output is treated as untrusted data.

---

## 3. Risk Level Cutoffs

The continuous score is mapped to discrete categorical tiers:

| Score Range | Risk Level | Description | Recommended Engine Action |
|---|---|---|---|
| **0.0 – 39.0** | `LOW` | Benign traffic or minimal advisory signals to approved destinations. | `ALLOW` (unless mandatory rule matches) |
| **39.1 – 69.0** | `MEDIUM` | Moderate data exposure (e.g. emails) or uninspected tunnels to unknown endpoints. | Candidate for `WARN` |
| **69.1 – 89.0** | `HIGH` | Significant data exposure (PII) or uninspected oversized payloads to external hosts. | Candidate for `ESCALATE` |
| **89.1 – 100.0** | `CRITICAL` | Multiple high-severity findings (secrets + prohibited/unknown destinations). | Candidate for `ESCALATE` (or `BLOCK` via mandatory rule) |

---

## 4. Interaction with the Decision Precedence Table

As established in Section 5 of the Blueprint:
1. **Row 2 (Mandatory BLOCK Rules)**:
   - Takes absolute precedence over risk score. Even if the score were 10.0, a matched mandatory BLOCK rule (e.g. `POL-MAND-SEC-001`) forces `BLOCK`.
2. **Row 6 (Risk Score Thresholds)**:
   - A score in `MEDIUM` (>= 39.1) can raise `ALLOW` to `WARN`.
   - A score in `HIGH` or `CRITICAL` (>= 69.1) can raise `ALLOW` or `WARN` to `ESCALATE`.
   - **A score alone NEVER produces `BLOCK`**.
3. **Null Score Handling**:
   - If `risk_score == null` due to agent timeout or failure, the Decision Engine skips threshold evaluation and defers to the configured Failure Policy (D3).

---

## 5. Versioning and Provenance
- **Scoring Version**: `1.0.0`
- **Owner Resolution**: Approved under Decision D4 as the normative baseline for Phase 7.
