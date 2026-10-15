"""Unit tests for proxy request normalizer and data hygiene (Phase 11).

Verifies:
1. Normalization of allowlisted fields (method, scheme, host, port, sanitized path).
2. Extraction of pseudonymous session ID from X-ARGUS-Session-ID (absent header = None).
3. Correlation ID preservation and generation.
4. Hard body-size cap enforcement (BODY_TOO_LARGE).
5. Text payload decoding (INSPECTED) vs binary/unsupported (UNSUPPORTED_CONTENT_TYPE).
6. Malformed text handling (EXTRACTION_FAILED).
7. Privacy and metadata hygiene: Authorization, Cookie, API keys never leak into metadata.
8. API serialization payload structure (event_to_api_payload).
"""

from unittest.mock import MagicMock

from mitmproxy import http

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.proxy.normalizer import event_to_api_payload, normalize_flow


def _make_dummy_flow(
    method: str = "POST",
    scheme: str = "http",
    host: str = "approved.corp.local",
    port: int = 80,
    path: str = "/api/v1/orders?token=secret123&user=admin",
    headers: dict[str, str] | None = None,
    content: bytes = b"test payload content",
) -> http.HTTPFlow:
    """Create a mock HTTPFlow for normalization tests."""
    flow = MagicMock(spec=http.HTTPFlow)
    flow.metadata = {}

    req = MagicMock(spec=http.Request)
    req.method = method
    req.scheme = scheme
    req.host = host
    req.port = port
    req.path = path
    req.headers = dict(headers or {})
    req.content = content

    flow.request = req
    flow.client_conn = MagicMock()
    flow.client_conn.peername = ("192.168.1.50", 49152)

    return flow


def test_normalizer_basic_fields_and_path_sanitization():
    """Verify standard allowlisted fields and query string stripping."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_dummy_flow(
        method="post",
        scheme="https",
        host="APPROVED.corp.local",
        port=443,
        path="/v1/data?secret_key=xyz999&debug=true",
        headers={"content-type": "text/plain"},
        content=b"hello world",
    )

    event = normalize_flow(flow, settings)

    assert event.method == "POST"
    assert event.scheme == "https"
    assert event.destination_host == "approved.corp.local"
    assert event.destination_port == 443
    assert event.sanitized_path == "/v1/data"
    assert "secret_key=xyz999" not in event.sanitized_path
    assert event.content_type == "text/plain"
    assert event.content_length == 11
    assert event.inspection_status == InspectionStatus.INSPECTED
    assert event.inspectable_content == "hello world"


def test_normalizer_session_id_extraction_and_absence():
    """Verify pseudonymous session ID extracted only from X-ARGUS-Session-ID; absent = None."""
    settings = Settings(session_id_header="X-ARGUS-Session-ID")

    # With session ID header
    flow_with_sess = _make_dummy_flow(
        headers={"X-ARGUS-Session-ID": "sess-user-98765"},
    )
    event_with_sess = normalize_flow(flow_with_sess, settings)
    assert event_with_sess.pseudonymous_session_id == "sess-user-98765"

    # Without session ID header
    flow_no_sess = _make_dummy_flow(headers={})
    event_no_sess = normalize_flow(flow_no_sess, settings)
    assert event_no_sess.pseudonymous_session_id is None


def test_normalizer_correlation_id_preservation():
    """Verify client-supplied request ID is preserved and not duplicated."""
    settings = Settings(request_id_header="X-ARGUS-Request-ID")
    flow = _make_dummy_flow(
        headers={"X-ARGUS-Request-ID": "req-client-fixed-4321"},
    )

    event = normalize_flow(flow, settings)
    assert event.correlation_id == "req-client-fixed-4321"
    assert flow.request.headers["X-ARGUS-Request-ID"] == "req-client-fixed-4321"


def test_normalizer_correlation_id_generation_when_absent():
    """Verify correlation ID is deterministically generated when absent from request."""
    settings = Settings(request_id_header="X-ARGUS-Request-ID")
    flow = _make_dummy_flow(headers={})

    event = normalize_flow(flow, settings)
    assert event.correlation_id.startswith("corr-")
    assert flow.request.headers["X-ARGUS-Request-ID"] == event.correlation_id


def test_normalizer_hard_body_size_cap():
    """Verify payload exceeding max_request_body_bytes is marked BODY_TOO_LARGE and unbuffered."""
    settings = Settings(max_request_body_bytes=50)
    large_payload = b"A" * 150
    flow = _make_dummy_flow(
        content=large_payload,
        headers={"content-type": "text/plain"},
    )

    event = normalize_flow(flow, settings)
    assert event.content_length == 150
    assert event.inspection_status == InspectionStatus.BODY_TOO_LARGE
    assert event.inspectable_content is None


def test_normalizer_empty_body_metadata_only():
    """Verify empty request body is marked METADATA_ONLY."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_dummy_flow(content=b"", headers={})

    event = normalize_flow(flow, settings)
    assert event.content_length == 0
    assert event.inspection_status == InspectionStatus.METADATA_ONLY
    assert event.inspectable_content is None


def test_normalizer_unsupported_binary_content_type():
    """Verify binary / non-text content type is marked UNSUPPORTED_CONTENT_TYPE."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_dummy_flow(
        headers={"content-type": "image/png"},
        content=b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert event.inspectable_content is None


def test_normalizer_extraction_failed_on_malformed_utf8():
    """Verify invalid UTF-8 in text content-type is marked EXTRACTION_FAILED."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_dummy_flow(
        headers={"content-type": "text/plain; charset=utf-8"},
        content=b"Valid prefix \xff\xfe\xaa invalid bytes",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.EXTRACTION_FAILED
    assert event.inspectable_content is None


def test_normalizer_metadata_hygiene_and_secret_redaction():
    """Verify sensitive headers (Authorization, Cookie, API keys) never leak into metadata."""
    settings = Settings()
    flow = _make_dummy_flow(
        headers={
            "Authorization": "Bearer super-secret-oauth-token-999",
            "Cookie": "session_id=confidential_cookie_12345",
            "Proxy-Authorization": "Basic dXNlcjpwYXNz",
            "X-ARGUS-API-Key": "internal-secret-token",
            "User-Agent": "TestClient/2.0",
        },
        path="/search?q=query&auth_token=sensitive123",
    )

    event = normalize_flow(flow, settings)

    metadata_str = str(event.metadata).lower()
    assert "super-secret-oauth-token-999" not in metadata_str
    assert "confidential_cookie_12345" not in metadata_str
    assert "internal-secret-token" not in metadata_str
    assert "sensitive123" not in metadata_str
    assert event.metadata.get("client_ip") == "192.168.1.50"
    assert event.metadata.get("user_agent") == "TestClient/2.0"
    # Query param keys present without values
    assert "q" in event.metadata.get("query_param_keys", [])
    assert "auth_token" in event.metadata.get("query_param_keys", [])


def test_event_to_api_payload_structure():
    """Verify event_to_api_payload correctly shapes JSON for /api/v1/analyze."""
    settings = Settings()
    flow = _make_dummy_flow(
        headers={"content-type": "application/json"},
        content=b'{"prompt": "Analyze sales report"}',
    )
    event = normalize_flow(flow, settings)

    payload = event_to_api_payload(event)
    assert "event" in payload
    evt = payload["event"]
    assert evt["destination_host"] == "approved.corp.local"
    assert evt["inspectable_content"] == '{"prompt": "Analyze sales report"}'
    assert evt["inspection_status"] == "inspected"
    assert evt["correlation_id"] == event.correlation_id
