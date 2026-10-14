# ARGUS AI — Assumptions and Risks Register

## 1. System and Technical Assumptions
- **Proxy Architecture**: Traffic interception relies exclusively on `mitmproxy` running Python lifecycle hooks. No secondary interception approach (e.g., eBPF, browser extensions, VPN drivers) is assumed or planned.
- **Local Controlled Test Environment**: All functional testing, demonstration, and validation assume an explicitly configured test client (e.g., `curl` or automated test scripts) directed through `mitmproxy` to a controlled destination simulator.
- **Independent Proof of Receipt**: The controlled destination simulator operates an independent, queryable receipt log storing hashes/metadata of actually received requests.
- **Decoupled Local Services**: The proxy adapter, analysis API (FastAPI), and destination simulator bind to `127.0.0.1` by default and authenticate communications using a pre-shared secret header (`X-ARGUS-API-Key`).
- **Runtime Environment**: Standard Python 3.11+ runtime on Windows/Linux with pinned dependencies managed via virtual environment and lockfile.
- **Offline Automated Testing**: Unit, API, proxy integration, and security tests run entirely offline with mock provider interfaces; no live external LLM API keys or external network connectivity are required for test passes.

---

## 2. Explicit Limitations and Unsupported Traffic
ARGUS AI explicitly documents what it does *not* support to maintain security honesty:

1. **Ordinary HTTPS CONNECT Tunnels**:
   - In standard HTTPS proxying (CONNECT tunnel), the proxy observes only connection metadata (SNI domain, port, IP, packet timing, byte count).
   - Encrypted HTTP request bodies, paths, headers, and query strings are **not** visible.
   - ARGUS AI explicitly marks such traffic as `inspection_status = metadata_only`. Uninspected traffic is **never** reported as "inspected and safe".
2. **Authorized TLS Interception Feasibility Lab (Tier 3, Phase 19)**:
   - Full HTTPS body inspection is possible *only* when the test client explicitly installs and trusts a dedicated local test Certificate Authority (CA).
   - Interception of third-party traffic without explicit administrative authorization and client certificate trust is strictly out of scope.
3. **Certificate Pinning**:
   - Applications employing TLS certificate pinning will reject the proxy's TLS certificate.
   - ARGUS AI does not attempt or claim to bypass certificate pinning.
4. **HTTP/3 and QUIC**:
   - UDP-based HTTP/3 / QUIC traffic is not handled by the initial TCP proxy configuration. Any such traffic must be blocked, dropped, or downgraded by the network environment to TCP/HTTP/1.1 or HTTP/2.
5. **Streaming and Chunked Uploads**:
   - Arbitrary streaming data that cannot be buffered within configured memory limits cannot be completely inspected before transmission begins. Such flows are flagged with `inspection_status = body_too_large` or `unsupported_content_type`.
6. **Unsupported Document Types**:
   - Only raw text/prompts and supported PDF and DOCX files (within bounded file sizes and page counts) are extracted and inspected. Archives, image OCR, audio/video, executable binaries, and proprietary formats are flagged as `unsupported_content_type`.

---

## 3. Privacy Boundaries and Data Protection
- **Synthetic Data by Default**: All development, unit tests, integration benchmarks, and evaluation datasets use synthetic or public benchmark data. No live corporate secrets, real PII, or actual production credentials may be committed or tested.
- **Transient In-Memory Content**:
  - The inspectable payload exists in memory only for the lifetime of an analysis call.
  - Payloads are never serialized into persistent logs, error stack traces, object `__repr__` methods, database rows, or dashboard API payloads.
- **Redaction of Sensitive Tokens**:
  - Authorization headers (Bearer tokens, Basic auth), session cookies, passwords, and API keys are automatically masked/redacted at the proxy adapter level before any internal transmission.
- **Secret-Free Repository**:
  - `.env` files, private keys, database passwords, and API secrets are excluded via `.gitignore` and provided strictly via local environment variables.

---

## 4. Risks and Mitigation Register

| Risk ID | Category | Description | Impact | Mitigation Strategy |
|---|---|---|---|---|
| **R1** | Security / Honesty | **Inspection Honesty Violation**: Reporting uninspected or encrypted tunnel traffic as "clean" or "safe". | Critical | Enforce strict `inspection_status` enum. Mandatory rule: uninspected traffic can never receive a clean `inspected` clearance. |
| **R2** | Testing / Bypass | **Localhost Proxy Bypass**: Standard HTTP libraries or browsers bypassing proxy configuration when connecting to `127.0.0.1` / `localhost`. | High | Test client must explicitly configure proxy endpoints; integration test suite asserts that every test correlation ID appears in the proxy log. |
| **R3** | Reliability / DoS | **ReDoS and Parser Hangs**: Malicious or complex regex patterns and PDF parsers stalling the proxy's async event loop. | High | Use linear-time regular expressions, execute document parsers in isolated threads/subprocesses with strict hard timeouts, enforce adversarial ReDoS test cases. |
| **R4** | Resource Exhaustion | **Decompression and File Bombs**: Malicious gzip/deflate/br streams or zip/PDF bombs causing out-of-memory crashes. | High | Hard caps on decompressed payload size and extraction byte/page counts; immediate abort and classification as `body_too_large` or `extraction_failed` if breached. |
| **R5** | Verification / Proof | **False Positive Enforcement Proof**: Assuming a request was blocked simply because the destination didn't receive it (when the destination was actually down or network dropped). | High | Mandatory two-step verification: execute a positive control request proving destination reachability, followed by bounded settle polling before asserting absence of the blocked ID. |
| **R6** | Availability vs Security | **Ambiguous Failure Semantics**: Undefined behavior when the analysis service times out or is unreachable. | High | Explicit fail-open vs. fail-closed configuration setting. In security test mode, fail-closed refuses all in-scope traffic; trade-offs are explicitly documented. |
| **R7** | Multi-Agent Security | **Prompt Injection against Analysis Agents**: Adversarial content within inspected payloads attempting to override agent instructions. | Medium | Treat inspected content strictly as untrusted data inputs. Deterministic pattern detectors and mandatory policy rules override all agent opinions and LLM outputs. |
| **R8** | Project Scope | **Scope Creep across 21 Phases**: Attempting to complete all advanced stretch features within a single final-year project timeline. | High | Establish 3 strict priority tiers with a hard cut line. Tier 1 delivers a complete, demonstrable, end-to-end working system; Tier 2 and 3 require explicit owner approval. |
