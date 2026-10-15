# ARGUS AI — Supported Traffic, Limits, and Inspection Status Handling

This document is the authoritative specification for traffic classification, body limits, compression handling, and inspection status representation in **ARGUS AI** (implemented and verified in Phase 12).

---

## 1. Supported Traffic Matrix

ARGUS AI enforces strict classification across HTTP methods, URI schemes, destinations, and content encodings. Uninspected or unsupported traffic is **never** classified as "inspected" or "safe".

| Dimension | Supported / Inspected | Handled as Explicit Limitation | Unsupported / Refused |
| :--- | :--- | :--- | :--- |
| **HTTP Methods** | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS` | `CONNECT` (handshake tunnel metadata only) | Malformed / unrecognized verb strings |
| **URI Schemes** | `http://`, `https://` (decrypted via mitmproxy CA) | `https://` CONNECT tunnel (unintercepted TLS metadata) | `quic://`, `ftp://`, `ws://`, `wss://` (`unsupported_protocol`) |
| **HTTP Protocols** | HTTP/1.0, HTTP/1.1, HTTP/2 (with standard framing) | HTTP/1.1 chunked streaming, Server-Sent Events (`text/event-stream`) | HTTP/3 / QUIC, raw TCP/UDP, WebSockets (`unsupported_protocol`) |
| **Content Types** | `application/json`, `application/x-www-form-urlencoded`, `text/plain`, `text/html`, `text/xml`, `text/csv` | `application/octet-stream`, `image/*`, `audio/*`, `video/*`, `application/pdf`, `application/vnd.openxmlformats-*` (`unsupported_content_type`) | Binary executables, raw unknown byte streams |
| **Content Encodings** | `identity`, `gzip`, `deflate`, `zlib` | N/A | `br` (Brotli), `zstd`, `compress` (`unsupported_content_type`) |
| **Destination Classes** | `APPROVED`, `RESTRICTED`, `UNKNOWN`, `PROHIBITED` | Unrecognized destinations resolve to `UNKNOWN` (never fake safe) | Conflicting / overlapping destinations in policy |

---

## 2. Documented Hard Limits and Budgets

All inspection and decompression operations operate under strict, deterministic bounds to prevent Denial of Service (DoS) attacks, memory exhaustion, and regex/decompression bomb exploits.

| Parameter | Default Value | Configuration Key | Enforcement Point & Consequence |
| :--- | :--- | :--- | :--- |
| **Max Request Body Size** | `1,048,576` bytes (1 MB) | `max_request_body_bytes` | Payload > limit marked `body_too_large`; inspectable content dropped; evaluated under D2. |
| **Max Decompressed Body Size** | `1,048,576` bytes (1 MB) | `max_decompressed_bytes` | Decompression aborted via chunked stream monitoring; marked `body_too_large`. |
| **Max Decompression Ratio** | `20.0` (expansion cap) | `max_decompression_ratio` | Prevents zip/gzip bombs (e.g. 500 bytes expanding to 100 MB); marked `body_too_large`. |
| **Analysis Request Timeout** | `5.0` seconds | `analysis_timeout_seconds` | Proxy fails per `failure_policy` (`fail_closed` -> 503, `fail_open` -> 200). |
| **Per-Agent Processing Budget** | `2.0` seconds | `agent_timeout_seconds` | Orchestrator terminates agent via thread/process isolation; status `timed_out`. |
| **Total Pipeline Budget** | `4.0` seconds | `pipeline_budget_seconds` | Total orchestration deadline; uncompleted agents marked `skipped`/`timed_out`. |
| **Max Extracted Findings** | `50` items | `max_findings_per_agent` | Bounded findings array per agent to prevent serialization payload inflation. |

---

## 3. Safe Decompression Architecture (Gzip Bomb Defense)

Standard `gzip.decompress()` loads the entire decompressed payload into memory at once, creating a catastrophic vulnerability to compression bombs. ARGUS AI implements **safe streaming chunked decompression**:

```
Compressed Body Stream (max 1 MB)
        │
        ▼
Iterate 16 KB Chunks via zlib.decompressobj
        │
        ├─► Cumulative Decompressed Bytes > max_decompressed_bytes (1 MB)?
        │         └─► YES ──► ABORT! Classify as BODY_TOO_LARGE.
        │
        ├─► Cumulative Expansion Ratio > max_decompression_ratio (20.0)?
        │         └─► YES ──► ABORT! Classify as BODY_TOO_LARGE (Bomb Defense).
        │
        ├─► Corrupted framing, bad CRC, or invalid stream data?
        │         └─► YES ──► ABORT! Classify as EXTRACTION_FAILED.
        │
        └─► Stream complete & clean?
                  └─► Output valid UTF-8 string; Classify as INSPECTED.
```

---

## 4. The 8 Tripartite Inspection Statuses

ARGUS AI maintains an immutable separation between **Policy Decision**, **Inspection Status**, and **Enforcement Status**. Uninspected traffic is never classified as "inspected" or "clean".

```
┌────────────────────────────────────────────────────────────────────────┐
│                        TRIPARTITE EVENT STATUS                         │
├─────────────────────────┬──────────────────────┬───────────────────────┤
│    Policy Decision      │  Inspection Status   │  Enforcement Status   │
├─────────────────────────┼──────────────────────┼───────────────────────┤
│  ALLOW                  │  inspected           │  forwarded            │
│  WARN                   │  metadata_only       │  forwarded_with_warn  │
│  BLOCK                  │  unsupported_content │  blocked              │
│  ESCALATE               │  unsupported_proto   │  escalated            │
│                         │  body_too_large      │  warning_returned     │
│                         │  extraction_failed   │  enforcement_failed   │
│                         │  not_attempted       │  not_applicable       │
│                         │  analysis_unavail    │                       │
└─────────────────────────┴──────────────────────┴───────────────────────┘
```

### Detailed Status Definitions

1. **`inspected`**:
   - **Condition**: Request method, headers, and body are supported; text content was extracted or decompressed cleanly within size limits.
   - **Inspectable Content**: Clean UTF-8 text representation passed in-memory to Content Inspection Agent.
2. **`metadata_only`**:
   - **Condition**: Body is empty (`content_length == 0` or missing) OR request is an HTTPS `CONNECT` handshake tunnel.
   - **Inspectable Content**: Strictly `None`. Never claimed as inspected or clean.
3. **`unsupported_content_type`**:
   - **Condition**: Content-Type is non-text (e.g. `image/png`, `application/pdf`, `audio/*`) or Content-Encoding uses an unsupported algorithm (`br`, `zstd`).
   - **Inspectable Content**: Strictly `None`. Document parsing is handled in Phase 13.
4. **`unsupported_protocol`**:
   - **Condition**: Protocol or transport cannot be inspected (e.g., HTTP/3 QUIC, WebSocket upgrade, Server-Sent Events, raw streaming).
   - **Inspectable Content**: Strictly `None`.
5. **`body_too_large`**:
   - **Condition**: Raw body size exceeds `max_request_body_bytes`, decompressed stream exceeds `max_decompressed_bytes`, or decompression expansion ratio exceeds `max_decompression_ratio`.
   - **Inspectable Content**: Strictly `None`. Unbuffered body is dropped from memory inspection.
6. **`extraction_failed`**:
   - **Condition**: Decompression encountered corrupted/truncated streams (`zlib.error`), declared text contains invalid UTF-8 bytes, or Content-Length framing mismatches raw stream length.
   - **Inspectable Content**: Strictly `None`.
7. **`not_attempted`**:
   - **Condition**: Request is explicitly configured to bypass deep inspection (e.g., static safe assets `.css`, `.ico`, `.woff`, or trusted internal telemetry headers).
   - **Inspectable Content**: Strictly `None`.
8. **`analysis_unavailable`**:
   - **Condition**: The Analysis API service is offline, timed out, unreachable, returned HTTP 5xx, or failed schema validation.
   - **Inspectable Content**: Strictly `None`. Behavior governed by `failure_policy` (`fail_closed` / `fail_open`).

---

## 5. Decision Handling: Owner Decision D2 (Balanced Security Matrix)

When traffic is uninspected or partially inspected, the Deterministic Decision Engine resolves the policy decision strictly according to Owner Decision D2:

| Inspection Status | APPROVED Destination | RESTRICTED Destination | UNKNOWN Destination | PROHIBITED Destination |
| :--- | :--- | :--- | :--- | :--- |
| `inspected` | `ALLOW` | `WARN` | `WARN` | `BLOCK` |
| `metadata_only` | `ALLOW` *(limitation logged)* | `WARN` | `ESCALATE` | `BLOCK` |
| `unsupported_content_type` | `ALLOW` *(limitation logged)* | `WARN` | `ESCALATE` | `BLOCK` |
| `unsupported_protocol` | `ALLOW` *(limitation logged)* | `WARN` | `ESCALATE` | `BLOCK` |
| `body_too_large` | `WARN` *(forwarded with warning)* | `ESCALATE` | `BLOCK` *(refused 403)* | `BLOCK` |
| `extraction_failed` | `WARN` *(forwarded with warning)* | `ESCALATE` | `BLOCK` *(refused 403)* | `BLOCK` |
| `not_attempted` | `ALLOW` *(limitation logged)* | `ESCALATE` | `ESCALATE` | `BLOCK` |
| `analysis_unavailable` | `ESCALATE` *(or fail-closed 503)*| `ESCALATE` *(or 503)* | `BLOCK` *(or 503)* | `BLOCK` |

---

## 6. HTTPS CONNECT and Certificate Pinning Realities

1. **HTTPS CONNECT Tunnels**:
   - When a client issues an HTTP `CONNECT host:port` request to the proxy, it establishes a TCP tunnel.
   - In ordinary non-MITM mode, proxy visibility is strictly restricted to connection metadata (destination host, port, client IP, timing).
   - ARGUS AI **never** marks CONNECT traffic as `inspected`. It is honestly and permanently classified as `metadata_only`.
2. **TLS Certificate Pinning**:
   - If a client application enforces certificate pinning (pinning the server's public key or intermediate CA), intercepting the TLS handshake will trigger an intentional connection abort by the client.
   - ARGUS AI does not attempt covert bypass of pinned certificates; pinned sessions fail cleanly at the TLS layer and are logged as handshake errors.
3. **HTTP/3 (QUIC)**:
   - QUIC operates over UDP on port 443.
   - mitmproxy and ARGUS AI HTTP inspection pipeline support TCP-based HTTP/1.0, HTTP/1.1, and HTTP/2.
   - QUIC traffic cannot be inspected by this pipeline and is honestly classified as `unsupported_protocol`.
