"""Request normalization and data hygiene for the ARGUS AI Proxy Gateway.

Extracts allowlisted metadata, applies hard body-size caps, normalizes pseudonymous
session IDs, and classifies factual payload visibility into InspectionStatus.
Guarantees that sensitive headers (Authorization, Cookie, API keys) are strictly
redacted and never leaked into metadata.
"""

import logging
import uuid
from typing import Any

from mitmproxy import http

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.core.normalized_event import NormalizedEvent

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


def normalize_flow(flow: http.HTTPFlow, settings: Settings) -> NormalizedEvent:
    """Normalize an intercepted mitmproxy HTTPFlow into a NormalizedEvent.

    Applies:
    1. Allowlisted metadata extraction with strict header sanitization.
    2. Request ID extraction or deterministic correlation ID propagation.
    3. Pseudonymous session ID extraction from the one agreed header.
    4. Hard body-size cap enforcement.
    5. Factual inspection status classification.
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

    # 4. Content Type & Raw Payload Inspection
    raw_content = request.content or b""
    content_length = len(raw_content)
    content_type_raw = _get_header(request.headers, "content-type") or "application/octet-stream"
    content_type_header = content_type_raw.lower()
    # Strip parameters like charset from MIME type for classification
    mime_type = content_type_header.split(";")[0].strip()

    max_bytes = settings.max_request_body_bytes
    inspectable_content: str | None = None
    inspection_status: InspectionStatus

    if content_length == 0:
        inspection_status = InspectionStatus.METADATA_ONLY
        inspectable_content = None
    elif content_length > max_bytes:
        # Hard body-size cap exceeded: defined behavior in Phase 11
        inspection_status = InspectionStatus.BODY_TOO_LARGE
        inspectable_content = None
        logger.warning(
            "Request %s body size (%d bytes) exceeds cap (%d bytes); marked body_too_large.",
            correlation_id,
            content_length,
            max_bytes,
        )
    else:
        # Check if content type is inspectable text
        is_text = any(sub in mime_type for sub in TEXT_CONTENT_TYPE_SUBSTRINGS)
        if is_text:
            try:
                inspectable_content = raw_content.decode("utf-8")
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

    # 5. Safe Allowlisted Metadata
    metadata: dict[str, Any] = {}
    if flow.client_conn and flow.client_conn.peername:
        metadata["client_ip"] = flow.client_conn.peername[0]
        metadata["client_port"] = flow.client_conn.peername[1]

    user_agent = _get_header(request.headers, "user-agent")
    if user_agent:
        metadata["user_agent"] = user_agent[:256]

    # Include sanitized query parameter keys only (no values)
    if "?" in raw_path:
        query_part = raw_path.split("?", 1)[1]
        param_keys = [kv.split("=")[0] for kv in query_part.split("&") if kv]
        metadata["query_param_keys"] = [k[:64] for k in param_keys[:20]]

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
