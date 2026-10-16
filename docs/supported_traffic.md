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
| **Content Types** | `application/json`, `application/x-www-form-urlencoded`, `text/*`, `multipart/form-data`, `application/pdf` (magic bytes `%PDF-`), `application/vnd.openxmlformats-officedocument.wordprocessingml.document` (DOCX magic bytes) | `application/octet-stream` (inspected if PDF/DOCX magic bytes; else `unsupported_content_type`), image-only scanned PDFs (`unsupported_content_type`), encrypted PDFs (`extraction_failed`), malformed PDFs (`extraction_failed`), DOCX zip bombs (`body_too_large`) | Binary executables, raw unknown byte streams |
| **Content Encodings** | `identity`, `gzip`, `deflate`, `zlib` | N/A | `br` (Brotli), `zstd`, `compress` (`unsupported_content_type`) |
| **Destination Classes** | `APPROVED`, `RESTRICTED`, `UNKNOWN`, `PROHIBITED` | Unrecognized destinations resolve to `UNKNOWN` (never fake safe) | Conflicting / overlapping destinations in policy |

---

## 2. Documented Hard Limits and Budgets

All inspection, decompression, and document parsing operations operate under strict, deterministic bounds to prevent Denial of Service (DoS) attacks, memory exhaustion, and regex/decompression bomb exploits.

| Parameter | Default Value | Configuration Key | Enforcement Point & Consequence |
| :--- | :--- | :--- | :--- |
| **Max Request Body Size** | `1,048,576` bytes (1 MB) | `max_request_body_bytes` | Payload > limit marked `body_too_large`; inspectable content dropped; evaluated under D2. |
| **Max Decompressed Body Size** | `1,048,576` bytes (1 MB) | `max_decompressed_bytes` | Decompression aborted via chunked stream monitoring; marked `body_too_large`. |
| **Max Decompression Ratio** | `20.0` (expansion cap) | `max_decompression_ratio` | Prevents gzip stream bombs (e.g. 500 bytes expanding to 100 MB); marked `body_too_large`. |
| **Max PDF Page Count** | `100` pages | `max_pdf_pages` | Subprocess checks `len(doc) > max_pages`; marked `body_too_large`. |
| **Max DOCX ZIP Entries** | `500` entries | `max_docx_entries` | Pre-flight ZIP check `len(infolist) > max_entries`; marked `body_too_large`. |
| **Max DOCX Expansion Ratio** | `50.0` (expansion cap) | `max_docx_decompression_ratio` | Pre-flight ZIP check uncompressed / archive size; marked `body_too_large`. |
| **Max Extracted Text Size** | `1,048,576` bytes (1 MB) | `max_extracted_text_bytes` | Cumulative document text safely truncated at cap; limitation recorded. |
| **Document Extraction Timeout**| `3.0` seconds | `document_extraction_timeout_seconds` | Isolated subprocess forcibly killed on timeout; marked `extraction_failed`. |
| **Max Multipart Parts** | `10` parts | `max_multipart_parts` | Parts exceeding cap trigger `body_too_large`; nested depth capped at 2. |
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

## 4. Document Inspection Architecture (Phase 13: PDF & DOCX)

ARGUS AI integrates PyMuPDF and python-docx with **subprocess isolation** and **strict container defense**:

1. **Subprocess Worker Isolation**:
   - Parsers for complex document formats (PDF, DOCX) run inside dedicated, isolated Python child processes (`argus_ai.documents.worker`).
   - A thread cannot forcibly terminate C-extension libraries (MuPDF, libxml2) during hung parsing or memory exhaustion. Process termination (`proc.kill()`) guarantees strict enforcement of `document_extraction_timeout_seconds`.
2. **Magic Byte Authentication**:
   - File types are identified strictly via magic bytes:
     - PDF: `%PDF-` prefix.
     - DOCX: `PK\x03\x04` container with `[Content_Types].xml` and `word/` members.
   - Declared `Content-Type` headers or file extensions that contradict magic bytes trigger `unsupported_content_type` with limitation `magic_byte_mismatch`.
3. **DOCX ZIP Container Defense (Zip Bomb Protection)**:
   - Before parsing XML, the ZIP archive is inspected in pre-flight:
     - Maximum member entries capped by `max_docx_entries` (500).
     - Maximum total uncompressed size capped by `max_decompressed_bytes` (1 MB / 10 MB).
     - Maximum expansion ratio capped by `max_docx_decompression_ratio` (50.0).
     - Encrypted archive flags trigger `extraction_failed` with `encrypted_document`.
4. **Complete Text Extraction Surface**:
   - DOCX: Paragraphs (assembles XML runs), table cells (both spaced and joined tokens for cross-cell split markers), headers, footers, and core properties.
   - PDF: Page text, cross-page boundary tokens (for split markers across pages), and document metadata (Title, Author, Subject, Keywords).
   - Filenames: Extracted from `Content-Disposition` or URL path and prepended as `[Filename: ...]`.
5. **Honest Limitations & Zero OCR**:
   - Scanned / image-only PDFs with no text layer are marked `unsupported_content_type` (`scanned_image_only_no_ocr`). No OCR is attempted.
   - Encrypted / password-protected documents are marked `extraction_failed` (`encrypted_document`).
   - Malformed / corrupted documents are marked `extraction_failed` (`malformed_document`).
   - Empty documents (0 bytes or 0 pages) are marked `metadata_only` (`empty_document`).
6. **Transient-Only Privacy Invariant**:
   - Temporary document files created for subprocess input are deleted in `finally:` blocks.
   - Extracted text is held in-memory transiently for Content Inspection Agent evaluation.
   - Extracted text is never written to persistent logs, JSONL audit rows, error messages, or `__repr__`.

---

## 5. The 8 Tripartite Inspection Statuses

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
   - **Condition**: Request method, headers, and body are supported; text content was extracted from plain text, decompressed gzip/deflate, or extracted from PDF/DOCX cleanly within limits.
   - **Inspectable Content**: Clean UTF-8 text representation passed in-memory to Content Inspection Agent.
2. **`metadata_only`**:
   - **Condition**: Body is empty (`content_length == 0` or missing), document is empty (0 bytes / 0 pages), OR request is an HTTPS `CONNECT` handshake tunnel.
   - **Inspectable Content**: Strictly `None`. Never claimed as inspected or clean.
3. **`unsupported_content_type`**:
   - **Condition**: Content-Type is non-text (e.g. `image/png`, `audio/*`), scanned/image-only PDF with no text layer, magic byte mismatch, or Content-Encoding uses an unsupported algorithm (`br`, `zstd`).
   - **Inspectable Content**: Strictly `None`.
4. **`unsupported_protocol`**:
   - **Condition**: Protocol or transport cannot be inspected (e.g., HTTP/3 QUIC, WebSocket upgrade, Server-Sent Events, raw streaming).
   - **Inspectable Content**: Strictly `None`.
5. **`body_too_large`**:
   - **Condition**: Raw body size exceeds `max_request_body_bytes`, decompressed stream exceeds `max_decompressed_bytes`, DOCX entry count exceeds `max_docx_entries`, or expansion ratio exceeds ratio caps.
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

---

## 7. Authorized TLS-Inspection Feasibility Lab (Phase 19, Owner Decision D10)

Phase 19 evaluates the feasibility of deep HTTPS content inspection under strictly controlled, authorized lab conditions:

### 1. Authorization Boundary and Lab Scope
- **Strict Confinement**: The TLS feasibility lab is limited to systems the project owner is authorized to inspect. It is **not** a covert surveillance or interception feature.
- **Ordinary CONNECT Invariant**: Ordinary HTTPS `CONNECT` tunnels remain permanently classified as `metadata_only` (`inspectable_content = None`). Deep content inspection is claimed **only** when explicit client trust and decrypted body availability are proven.

### 2. Tested Configuration and Test Stack
- **Test Client**: Python `httpx 0.28.1` client using HTTP/1.1 over TLS 1.3/1.2.
- **Project-Owned Test CA**: Generated dynamically in an isolated ephemeral directory using `mitmproxy.certs.CertStore(key_size=2048)`.
- **Zero Git Secrets**: Ephemeral CA private keys and certificates are never committed to Git.
- **Client Trust Opt-In**: Client trust is established strictly per-client via `httpx.Client(verify=ca_cert_path)`. Zero machine-wide, OS root, or enterprise trust stores are altered.
- **Controlled Destination**: Local `DestinationSimulator` running over TLS on `127.0.0.1` using an ephemeral server certificate with Subject Alternative Names (SAN).
- **Proxy Gateway**: mitmproxy 11.x DumpMaster with `ArgusProxyAdapter` and `ProxyServer(confdir=..., ssl_insecure=True)`.

### 3. Empirical Verification Outcomes
1. **Body Visibility Proven**: Decrypted HTTPS requests expose complete plaintext bodies in-memory. `normalize_flow` classifies the request as `InspectionStatus.INSPECTED` and extracts `inspectable_content`.
2. **Safe Request Forwarding**: Safe HTTPS payloads are evaluated as `PolicyDecision.ALLOW`, forwarded upstream over TLS, and confirmed by the independent destination receipt log.
3. **Prohibited Request Blocking**: Payloads containing synthetic secrets (`ARGUS_TEST_KEY_...`) are evaluated as `PolicyDecision.BLOCK`, refused with `HTTP 403 Forbidden` before upstream forwarding, and verified absent from destination receipts following a positive-control reachability check.
4. **Untrusted Client TLS Error**: Clients configured with standard system trust (not trusting the ephemeral test CA) fail cleanly during the TLS handshake with `httpx.ConnectError` / `ssl.SSLError`.
5. **CA Removal / Revocation**: Removing the test CA from the client configuration revokes trust and blocks all subsequent HTTPS connections.
6. **Upstream Failure Handling**: When the destination server is down or unreachable, the proxy catches the upstream failure and returns a structured `502 Bad Gateway` / `503 Service Unavailable` response per failure policy.
7. **Clean Teardown and Purge**: The `teardown_tls_lab_directory` utility cleanly deletes all ephemeral certificates, keys, and temporary directories upon test completion.

### 4. Honest Protocol and Application Exclusions
- **Certificate Pinning**: Applications enforcing certificate pinning (e.g. mobile banking apps, hardened desktop clients) reject proxy-minted certificates and abort the connection at the TLS layer. ARGUS AI does not claim or attempt covert pinning bypass.
- **HTTP/3 (QUIC)**: Operates over UDP and cannot be processed by the TCP-based TLS proxy pipeline; classified as `unsupported_protocol`.
- **Production Feasibility Boundary**: In production environments without managed enterprise device enrollment (MDM/GPO) and controlled CA distribution, ordinary HTTPS CONNECT traffic remains `metadata_only`.

