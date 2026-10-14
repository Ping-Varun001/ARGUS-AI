# ARGUS AI — Threat Model and Security Architecture

This document establishes the threat model for the **ARGUS AI** Proxy Security Gateway and Multi-Agent Analysis Platform, initiated in **Phase 4** per `docs/blueprint.md`.

---

## 1. System Scope & Trust Boundaries

```
[ Untrusted Client Application ]
             │
             ▼ (HTTP / HTTPS CONNECT)
┌───────────────────────────────────────────────┐
│              mitmproxy Gateway                │
│  - Intercepts requests & extracts metadata    │
│  - Enforces ALLOW, WARN, BLOCK, ESCALATE      │
└───────────────────────┬───────────────────────┘
                        │ HTTP / JSON (Authenticated with X-ARGUS-API-Key)
                        ▼
┌───────────────────────────────────────────────┐
│          ARGUS AI Analysis Service            │
│  - Transient in-memory inspectable_content    │
│  - Deterministic Detectors (Linear-time)      │
│  - Specialized Agents (Content, Policy, etc.) │
│  - Deterministic Decision Engine (Final Auth) │
└───────────────────────┬───────────────────────┘
                        │
             ┌──────────┴──────────┐
             ▼                     ▼
[ PostgreSQL Audit DB ]   [ Controlled Destination Simulator ]
(Sanitized metadata only)  (Independent receipt verification)
```

### Trust Zones
1. **Zone 0: Client Environment (Untrusted)**: End-user workstations and client applications. May run malicious scripts, unauthorized tooling, or misconfigured software.
2. **Zone 1: Network Ingress (Proxy Adapter)**: mitmproxy gateway process. Terminates client HTTP/HTTPS connections and extracts structured events.
3. **Zone 2: Analysis Service (Controlled)**: FastAPI analysis backend. Evaluates transient inspectable content in memory only.
4. **Zone 3: Audit & Persistence (Secure)**: Stores event metadata, policy decisions, and enforcement receipts. Must NEVER store raw payload bodies.
5. **Zone 4: External Destinations**: Egress endpoints. Can be approved corporate services, restricted partner APIs, prohibited sites, or unknown public internet destinations.

---

## 2. Threat Actors and Capabilities

- **Insider Exfiltrator**: An authenticated internal employee or automated process attempting to send credentials, API keys, customer PII, or company intellectual property to external endpoints.
- **Malicious External Endpoint**: A server attempting to trick clients or exploit proxy parsing vulnerabilities.
- **Adversarial Input Generator**: An attacker crafting inputs designed to trigger Regular Expression Denial of Service (ReDoS) or algorithmic complexity attacks against analysis components.
- **Eavesdropper / Local Attacker**: An adversary attempting to harvest secrets from log files, console outputs, core dumps, or test artifacts.

---

## 3. Threat Categories and Mitigations

### Threat T-01: Algorithmic Complexity and ReDoS
- **Risk**: Adversary injects pathological repeating strings designed to cause catastrophic backtracking in regular expressions, stalling proxy threads.
- **Mitigation**:
  - All detector regexes are reviewed to ensure strict linear-time performance (no nested quantifiers, no overlapping greedy branches).
  - Every detector enforces an input cap (default: 64 KB). Excess content is truncated with a recorded limitation notice.
  - Linear-time execution tests assert bounded processing (<100 ms) even against 100,000-character adversarial probes.

### Threat T-02: Secret Leakage into Persistent Storage or Logs
- **Risk**: Sensitive credentials intercepted by the proxy are accidentally persisted in application logs, database columns, error traces, or UI payloads.
- **Mitigation**:
  - Content field `inspectable_content` is strictly transient in-memory only (`exclude=True`, `repr=False`, custom `__repr__` exclusion).
  - Logging infrastructure employs a credential-redaction filter intercepting Bearer tokens, Basic auth, API keys, and cookie headers.
  - Detectors emit only masked evidence snippets (`redacted_evidence`), never raw payload excerpts.

### Threat T-03: Policy Override via AI Hallucination or Risk Score
- **Risk**: A language model or risk scoring agent misclassifies exfiltrated credentials as "benign", overriding a security block.
- **Mitigation**:
  - The Deterministic Decision Engine has final, exclusive authority over all policy decisions.
  - Mandatory policy rules (e.g., blocking secrets or prohibited destinations) have highest precedence and **cannot be overridden** by risk scores, LLM explanations, or agent consensus.

### Threat T-04: Fail-Open Egress During Service Outages
- **Risk**: If the analysis service crashes or becomes unreachable, the proxy silently forwards sensitive requests without inspection.
- **Mitigation**:
  - Decision D3 mandates a configurable failure policy. The security testing default is **fail-closed**, ensuring requests are refused or escalated when analysis is unavailable.
  - Any fallback action records an explicit reason code indicating that a failure policy, rather than normal inspection, governed the decision.

### Threat T-05: Uninspected Traffic Misrepresented as Clean
- **Risk**: Traffic that cannot be decrypted (e.g., HTTPS CONNECT tunnels without TLS inspection) is recorded as "clean" or "safe".
- **Mitigation**:
  - Strict tripartite separation: `policy_decision`, `inspection_status`, and `enforcement_status` are distinct fields.
  - Decision D2 (Balanced Security Matrix) explicitly maps every non-inspected status (e.g., `metadata_only`, `unsupported_content_type`, `body_too_large`) to a policy outcome, refusing to infer safety from absence of inspection.

---

## 4. Security Verification Plan
- **Phase 4**: Linear-time ReDoS timing tests, input cap truncation tests, destination list conflict validation.
- **Phase 8**: Complete table-driven tests for every row of the Decision Precedence Table.
- **Phase 11**: Proxy enforcement verified with independent destination receipt log + positive control.
- **Phase 20**: Final held-out adversarial evaluation and project security freeze.
