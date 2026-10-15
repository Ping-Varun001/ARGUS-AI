"""Request normalization, data hygiene, and inspection status classification (Phase 12).

Classifies method, scheme, protocol, destination, content type, and body availability
into the immutable tripartite InspectionStatus enums fixed in Phase 3:
- inspected: Text payload within size caps decoded cleanly for inspection.
- metadata_only: HTTPS CONNECT tunnel handshake or empty body (headers only).
- unsupported_content_type: Binary, image, audio, video, or unsupported compression algorithm.
- unsupported_protocol: HTTP/3 (QUIC), WebSocket (ws/wss), FTP, or unbuffered streaming.
- body_too_large: Raw payload or decompressed stream exceeds hard size/ratio caps (bomb protection).
- extraction_failed: Corrupted gzip/zlib stream, malformed UTF-8, or truncated framing.
- not_attempted: Explicitly exempt from inspection by policy (e.g. static safe assets).
- analysis_unavailable: Analysis API outage, timeout, or unreachable service.

Guarantees:
1. Decompression limits prevent zip-bomb / gzip-bomb bypass of body size limits.
2. Uninspectable content is never labeled as "inspected" or "safe".
3. HTTPS CONNECT exposes tunnel metadata only, never inspected body.
4. Sensitive headers (Authorization, Cookie, API keys) are strictly redacted from metadata.
"""

import email
import email.policy
import logging
import re
import uuid
import zlib
from typing import Any

from mitmproxy import http

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.documents import DocumentType, detect_document_type, extract_document

logger = logging.getLogger("argus_ai.proxy.normalizer")

# Headers strictly prohibited from metadata extraction
DISALLOWED_METADATA_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-argus-api-key",
    "x-api-key",
    "api-key",
}

# Content types considered inspectable text
TEXT_CONTENT_TYPE_SUBSTRINGS = (
    "text/",
    "application/json",
    "application/xml",
    "application/x-www-form-urlencoded",
    "application/javascript",
)

# Supported compression encodings
SUPPORTED_COMPRESSION_ENCODINGS = ("gzip", "x-gzip", "deflate", "zlib")

# Supported transport schemes
SUPPORTED_SCHEMES = ("http", "https")

# Static asset extensions commonly exempt from body inspection
STATIC_ASSET_EXTENSIONS = (
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
)


def _get_header(headers: Any, target_name: str) -> str | None:
    """Retrieve header value case-insensitively across dict and mitmproxy Headers."""
    if hasattr(headers, "get"):
        val = headers.get(target_name)
        if val is not None:
            return str(val)
        val = headers.get(target_name.lower())
        if val is not None:
            return str(val)
    if hasattr(headers, "items"):
        target_lower = target_name.lower()
        for k, v in headers.items():
            if str(k).lower() == target_lower:
                return str(v)
    return None


def decompress_payload(
    raw_content: bytes,
    encoding: str,
    settings: Settings,
) -> tuple[bytes | None, InspectionStatus]:
    """Safely decompress payload with hard size limits and compression-bomb defense.

    Returns:
        tuple of (decompressed_bytes, inspection_status)
    """
    enc = encoding.lower().strip()
    if enc in ("", "identity"):
        return raw_content, InspectionStatus.INSPECTED

    if enc not in SUPPORTED_COMPRESSION_ENCODINGS:
        logger.debug("Unsupported compression encoding: %s", enc)
        return None, InspectionStatus.UNSUPPORTED_CONTENT_TYPE

    max_decomp = settings.max_decompressed_bytes
    max_ratio = settings.max_decompression_ratio
    raw_size = len(raw_content)

    if raw_size == 0:
        return b"", InspectionStatus.METADATA_ONLY

    try:
        if enc in ("gzip", "x-gzip"):
            # zlib.MAX_WBITS | 16 instructs zlib to parse gzip header and CRC
            decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)
        else:
            decompressor = zlib.decompressobj()

        decompressed_chunks: list[bytes] = []
        total_decompressed = 0
        chunk_size = 16384

        for i in range(0, raw_size, chunk_size):
            chunk = raw_content[i : i + chunk_size]
            # Bounded decompression: stop immediately if cap exceeded
            decomp_chunk = decompressor.decompress(chunk, max_decomp - total_decompressed + 1)
            if decomp_chunk:
                decompressed_chunks.append(decomp_chunk)
                total_decompressed += len(decomp_chunk)
                if total_decompressed > max_decomp:
                    logger.warning(
                        "Decompressed size (%d bytes) exceeds cap (%d bytes); "
                        "marked body_too_large.",
                        total_decompressed,
                        max_decomp,
                    )
                    return None, InspectionStatus.BODY_TOO_LARGE

        # Flush any remaining bytes from stream
        flush_chunk = decompressor.flush()
        if flush_chunk:
            decompressed_chunks.append(flush_chunk)
            total_decompressed += len(flush_chunk)
            if total_decompressed > max_decomp:
                logger.warning(
                    "Decompressed size on flush (%d bytes) exceeds cap (%d bytes); "
                    "marked body_too_large.",
                    total_decompressed,
                    max_decomp,
                )
                return None, InspectionStatus.BODY_TOO_LARGE

        # Compression bomb detection: check expansion ratio for non-trivial payloads (> 10 KB)
        if raw_size > 0 and total_decompressed > 10240:
            ratio = total_decompressed / raw_size
            if ratio > max_ratio:
                logger.warning(
                    "Compression bomb detected: expansion ratio %.1f > %.1f; "
                    "marked body_too_large.",
                    ratio,
                    max_ratio,
                )
                return None, InspectionStatus.BODY_TOO_LARGE

        return b"".join(decompressed_chunks), InspectionStatus.INSPECTED

    except (zlib.error, Exception) as exc:
        logger.debug("Decompression failed for encoding %s: %s", enc, exc)
        return None, InspectionStatus.EXTRACTION_FAILED


def parse_multipart_payload(
    raw_content: bytes,
    content_type_header: str,
    settings: Settings,
) -> tuple[str | None, InspectionStatus, list[str]]:
    """Parse multipart/form-data payload with part count, size, and nesting limits.

    Extracts text from form fields and inspects documents (PDF/DOCX) via isolated subprocess.
    Returns:
        tuple of (inspectable_content, inspection_status, limitations)
    """
    header_bytes = (
        b"Content-Type: " + content_type_header.encode("latin-1", errors="replace") + b"\r\n\r\n"
    )
    full_msg_bytes = header_bytes + raw_content

    try:
        msg = email.message_from_bytes(full_msg_bytes, policy=email.policy.HTTP)
    except Exception as exc:
        logger.debug("Failed to parse multipart MIME message: %s", exc)
        return None, InspectionStatus.EXTRACTION_FAILED, ["malformed_multipart_framing"]

    if not msg.is_multipart():
        return None, InspectionStatus.EXTRACTION_FAILED, ["not_a_multipart_message"]

    max_parts = settings.max_multipart_parts
    all_leaf_parts = []
    queue = [(p, 1) for p in msg.iter_parts()]

    while queue:
        part, depth = queue.pop(0)
        if len(all_leaf_parts) >= max_parts:
            logger.warning(
                "Multipart parts count exceeds limit %d; marked body_too_large.", max_parts
            )
            return (
                None,
                InspectionStatus.BODY_TOO_LARGE,
                [f"multipart_part_limit_exceeded (cap={max_parts})"],
            )

        if part.is_multipart():
            if depth >= 2:
                logger.warning("Multipart nesting depth exceeds limit 2; marked body_too_large.")
                return None, InspectionStatus.BODY_TOO_LARGE, ["multipart_nesting_depth_exceeded"]
            for subpart in part.iter_parts():
                queue.append((subpart, depth + 1))
        else:
            all_leaf_parts.append(part)

    if not all_leaf_parts:
        return None, InspectionStatus.METADATA_ONLY, ["empty_multipart_body"]

    part_statuses: list[InspectionStatus] = []
    part_limitations: list[str] = []
    extracted_sections: list[str] = []

    for idx, part in enumerate(all_leaf_parts):
        filename = part.get_filename()
        part_declared_type = (part.get_content_type() or "").lower().strip()
        field_name = part.get_param("name", header="content-disposition")
        payload_bytes = part.get_payload(decode=True) or b""

        if len(payload_bytes) > settings.max_request_body_bytes:
            part_statuses.append(InspectionStatus.BODY_TOO_LARGE)
            part_limitations.append(f"part_{idx + 1}_size_exceeded")
            continue

        if len(payload_bytes) == 0:
            part_statuses.append(InspectionStatus.METADATA_ONLY)
            continue

        magic_type = detect_document_type(payload_bytes)
        is_doc_mime = part_declared_type in (
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/docx",
            "application/msword",
        )
        is_doc_ext = bool(filename and filename.lower().endswith((".pdf", ".docx")))

        if magic_type in (DocumentType.PDF, DocumentType.DOCX) or is_doc_mime or is_doc_ext:
            doc_result = extract_document(
                payload_bytes,
                filename=filename,
                declared_type=part_declared_type,
                settings=settings,
            )
            part_statuses.append(doc_result.status)
            part_limitations.extend(doc_result.limitations)
            if doc_result.text:
                extracted_sections.append(
                    f"--- Part {idx + 1} [File: {filename or 'unnamed'}] ---\n" + doc_result.text
                )
        elif (
            part.get_content_maintype() == "text"
            or any(sub in part_declared_type for sub in TEXT_CONTENT_TYPE_SUBSTRINGS)
            or not filename
        ):
            try:
                text_val = payload_bytes.decode("utf-8")
                part_statuses.append(InspectionStatus.INSPECTED)
                extracted_sections.append(
                    f"--- Part {idx + 1} [Field: {field_name or 'unnamed'}] ---\n" + text_val
                )
            except UnicodeDecodeError:
                part_statuses.append(InspectionStatus.EXTRACTION_FAILED)
                part_limitations.append(f"part_{idx + 1}_text_decode_failed")
        else:
            part_statuses.append(InspectionStatus.UNSUPPORTED_CONTENT_TYPE)
            part_limitations.append(f"part_{idx + 1}_unsupported_type_{part_declared_type}")

    if InspectionStatus.BODY_TOO_LARGE in part_statuses:
        agg_status = InspectionStatus.BODY_TOO_LARGE
    elif InspectionStatus.EXTRACTION_FAILED in part_statuses:
        agg_status = InspectionStatus.EXTRACTION_FAILED
    elif InspectionStatus.UNSUPPORTED_CONTENT_TYPE in part_statuses:
        agg_status = InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    elif all(s == InspectionStatus.METADATA_ONLY for s in part_statuses):
        agg_status = InspectionStatus.METADATA_ONLY
    else:
        agg_status = InspectionStatus.INSPECTED

    combined_text = None
    if extracted_sections and agg_status == InspectionStatus.INSPECTED:
        combined_text = "\n\n".join(extracted_sections)
        encoded = combined_text.encode("utf-8")
        if len(encoded) > settings.max_extracted_text_bytes:
            combined_text = encoded[: settings.max_extracted_text_bytes].decode(
                "utf-8", errors="ignore"
            )
            part_limitations.append(
                f"multipart_text_truncated (cap={settings.max_extracted_text_bytes})"
            )

    return combined_text, agg_status, part_limitations


def normalize_flow(flow: http.HTTPFlow, settings: Settings) -> NormalizedEvent:
    """Normalize an intercepted mitmproxy HTTPFlow into a NormalizedEvent.

    Implements complete classification logic for all 8 inspection statuses:
    1. Scheme & protocol validation (unsupported_protocol for QUIC, ws, wss, ftp).
    2. Method validation (metadata_only for HTTPS CONNECT tunnel handshake).
    3. Policy exemption check (not_attempted for static assets / bypass flag).
    4. Streaming validation (unsupported_protocol for unbuffered streaming).
    5. Hard body-size cap enforcement (body_too_large).
    6. Truncated framing validation (extraction_failed).
    7. Safe decompression with bomb defense (body_too_large / extraction_failed).
    8. Content-type and UTF-8 validation (inspected / unsupported_content_type / extraction_failed).
    """
    request = flow.request
    if not request:
        raise ValueError("Cannot normalize flow without request object.")

    # 1. Correlation and Request ID
    req_id_header = getattr(settings, "request_id_header", "X-ARGUS-Request-ID")
    client_req_id = _get_header(request.headers, req_id_header)
    if client_req_id and client_req_id.strip():
        correlation_id = client_req_id.strip()
    else:
        correlation_id = f"corr-{uuid.uuid4().hex[:16]}"
        request.headers[req_id_header] = correlation_id

    # 2. Pseudonymous Session ID (single agreed header, absent = no session)
    sess_id_header = getattr(settings, "session_id_header", "X-ARGUS-Session-ID")
    raw_session = _get_header(request.headers, sess_id_header)
    pseudonymous_session_id: str | None = None
    if raw_session and raw_session.strip():
        pseudonymous_session_id = raw_session.strip()

    # 3. Method, Scheme, Host, Port, Path
    method = request.method.upper() if request.method else "GET"
    scheme = request.scheme.lower() if request.scheme else "http"
    host = request.host.lower() if request.host else "unknown"
    port = request.port if request.port else (443 if scheme == "https" else 80)

    # Sanitize path: strip query parameters to avoid leaking tokens in URLs
    raw_path = request.path or "/"
    sanitized_path = raw_path.split("?")[0]
    if not sanitized_path.startswith("/"):
        sanitized_path = "/" + sanitized_path

    # Metadata extraction
    metadata: dict[str, Any] = {}
    if flow.client_conn and flow.client_conn.peername:
        metadata["client_ip"] = flow.client_conn.peername[0]
        metadata["client_port"] = flow.client_conn.peername[1]

    user_agent = _get_header(request.headers, "user-agent")
    if user_agent:
        metadata["user_agent"] = user_agent[:256]

    if "?" in raw_path:
        query_part = raw_path.split("?", 1)[1]
        param_keys = [kv.split("=")[0] for kv in query_part.split("&") if kv]
        metadata["query_param_keys"] = [k[:64] for k in param_keys[:20]]

    # Content length & content type
    # Safe retrieval of raw wire bytes without mitmproxy's un-guarded automatic decode
    try:
        raw_val = getattr(request, "raw_content", None)
        raw_content = raw_val if isinstance(raw_val, bytes) else getattr(request, "content", None)
        raw_content = raw_content if isinstance(raw_content, bytes) else b""
    except Exception:
        raw_content = b""

    content_length = len(raw_content)
    content_type_raw = _get_header(request.headers, "content-type") or "application/octet-stream"
    content_type_header = content_type_raw.lower()
    mime_type = content_type_header.split(";")[0].strip()

    max_bytes = settings.max_request_body_bytes
    inspectable_content: str | None = None
    inspection_status: InspectionStatus

    # -------------------------------------------------------------------------
    # CLASSIFICATION LOGIC (PHASE 12)
    # -------------------------------------------------------------------------

    # Case 1: Scheme / Protocol Unsupported (HTTP/3, QUIC, WebSocket, FTP)
    is_quic = (
        scheme == "quic"
        or flow.metadata.get("argus_protocol") in ("quic", "http/3")
        or _get_header(request.headers, "upgrade") == "websocket"
        or scheme in ("ws", "wss", "ftp")
    )
    if scheme not in SUPPORTED_SCHEMES or is_quic:
        inspection_status = InspectionStatus.UNSUPPORTED_PROTOCOL
        inspectable_content = None

    # Case 2: HTTPS CONNECT Handshake (Tunnel metadata only; never "inspected")
    elif method == "CONNECT":
        inspection_status = InspectionStatus.METADATA_ONLY
        inspectable_content = None

    # Case 3: Policy Not-Attempted Inspection (Static safe assets, bypass flag)
    elif (
        flow.metadata.get("argus_not_attempted") is True
        or _get_header(request.headers, "x-argus-bypass-inspection") == "true"
        or any(sanitized_path.lower().endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)
    ):
        inspection_status = InspectionStatus.NOT_ATTEMPTED
        inspectable_content = None

    # Case 4: Unbuffered Live Streaming Bodies & Streaming MIME types
    elif flow.metadata.get("argus_streaming") == "unbuffered" or mime_type == "text/event-stream":
        inspection_status = InspectionStatus.UNSUPPORTED_PROTOCOL
        inspectable_content = None

    # Case 5: Empty Body (Headers / metadata only)
    elif content_length == 0:
        inspection_status = InspectionStatus.METADATA_ONLY
        inspectable_content = None

    # Case 6: Hard Body-Size Cap Exceeded
    elif content_length > max_bytes:
        inspection_status = InspectionStatus.BODY_TOO_LARGE
        inspectable_content = None
        logger.warning(
            "Request %s raw body size (%d bytes) exceeds cap (%d bytes); marked body_too_large.",
            correlation_id,
            content_length,
            max_bytes,
        )

    else:
        # Case 7: Truncated Framing Check (Content-Length mismatch)
        cl_header = _get_header(request.headers, "content-length")
        is_truncated = False
        if cl_header:
            try:
                expected_len = int(cl_header.strip())
                if content_length < expected_len - 5:
                    is_truncated = True
            except ValueError:
                pass

        if is_truncated:
            inspection_status = InspectionStatus.EXTRACTION_FAILED
            inspectable_content = None
            logger.debug(
                "Request %s content length mismatch (%d < expected %s); marked extraction_failed.",
                correlation_id,
                content_length,
                cl_header,
            )
        else:
            # Case 8: Compressed Payload Decompression (gzip, deflate, zlib)
            content_encoding = _get_header(request.headers, "content-encoding") or ""
            decomp_bytes, decomp_status = decompress_payload(
                raw_content, content_encoding, settings
            )

            if decomp_status != InspectionStatus.INSPECTED:
                # Decompression resulted in BODY_TOO_LARGE, EXTRACTION_FAILED, or UNSUPPORTED
                inspection_status = decomp_status
                inspectable_content = None
            else:
                inspectable_bytes = decomp_bytes or b""

                # Case 9: Content Type, Multipart & Document Inspection
                if mime_type == "multipart/form-data":
                    (
                        inspectable_content,
                        inspection_status,
                        multi_limits,
                    ) = parse_multipart_payload(inspectable_bytes, content_type_raw, settings)
                    if multi_limits:
                        metadata["document_limitations"] = multi_limits
                else:
                    doc_type = detect_document_type(inspectable_bytes)
                    is_doc_mime = mime_type in (
                        "application/pdf",
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        "application/docx",
                        "application/msword",
                    )
                    is_doc_ext = any(
                        sanitized_path.lower().endswith(ext) for ext in (".pdf", ".docx")
                    )

                    if (
                        doc_type in (DocumentType.PDF, DocumentType.DOCX)
                        or is_doc_mime
                        or is_doc_ext
                    ):
                        filename = None
                        cd_hdr = _get_header(request.headers, "content-disposition")
                        if cd_hdr:
                            m_fn = re.search(
                                r'filename\*?=(?:["\']([^"\']+)["\']|([^;\s]+))',
                                cd_hdr,
                                re.IGNORECASE,
                            )
                            if m_fn:
                                filename = m_fn.group(1) or m_fn.group(2)
                        if not filename and is_doc_ext:
                            filename = sanitized_path.rsplit("/", 1)[-1]

                        doc_res = extract_document(
                            inspectable_bytes,
                            filename=filename,
                            declared_type=mime_type,
                            settings=settings,
                        )
                        inspection_status = doc_res.status
                        inspectable_content = doc_res.text
                        if doc_res.limitations:
                            metadata["document_limitations"] = doc_res.limitations
                        if doc_res.metadata:
                            metadata.update(doc_res.metadata)
                    else:
                        is_text = any(sub in mime_type for sub in TEXT_CONTENT_TYPE_SUBSTRINGS)
                        if is_text:
                            try:
                                inspectable_content = inspectable_bytes.decode("utf-8")
                                inspection_status = InspectionStatus.INSPECTED
                            except UnicodeDecodeError:
                                inspectable_content = None
                                inspection_status = InspectionStatus.EXTRACTION_FAILED
                                logger.debug(
                                    "Request %s failed UTF-8 decoding; marked extraction_failed.",
                                    correlation_id,
                                )
                        else:
                            inspectable_content = None
                            inspection_status = InspectionStatus.UNSUPPORTED_CONTENT_TYPE

    return NormalizedEvent(
        event_id=f"evt-{uuid.uuid4().hex[:16]}",
        correlation_id=correlation_id,
        schema_version="1.0",
        source_type="proxy",
        method=method,
        scheme=scheme,
        destination_host=host,
        destination_port=port,
        sanitized_path=sanitized_path,
        content_type=mime_type,
        content_length=content_length,
        inspection_status=inspection_status,
        extraction_status="none",
        pseudonymous_session_id=pseudonymous_session_id,
        content_fingerprint=None,
        metadata=metadata,
        inspectable_content=inspectable_content,
    )


def event_to_api_payload(event: NormalizedEvent) -> dict[str, Any]:
    """Serialize NormalizedEvent into the JSON payload expected by /api/v1/analyze.

    Explicitly includes transient inspectable_content over the internal localhost wire
    while preserving NormalizedEvent's default exclusion for persistence models.
    """
    return {
        "event": {
            "event_id": event.event_id,
            "correlation_id": event.correlation_id,
            "schema_version": event.schema_version,
            "timestamp_utc": event.timestamp_utc,
            "source_type": event.source_type,
            "method": event.method,
            "scheme": event.scheme,
            "destination_host": event.destination_host,
            "destination_port": event.destination_port,
            "sanitized_path": event.sanitized_path,
            "content_type": event.content_type,
            "content_length": event.content_length,
            "inspection_status": event.inspection_status.value,
            "extraction_status": event.extraction_status,
            "pseudonymous_session_id": event.pseudonymous_session_id,
            "content_fingerprint": event.content_fingerprint,
            "metadata": event.metadata,
            "inspectable_content": event.inspectable_content,
        }
    }
