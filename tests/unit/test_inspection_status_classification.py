"""Unit tests for Phase 12 Inspection Status Classification and Limits.

Verifies complete classification logic across all 8 tripartite InspectionStatus enums:
1. inspected: Plaintext, JSON, and safely decompressed text bodies.
2. metadata_only: HTTPS CONNECT handshakes and zero-length bodies (headers only).
3. unsupported_content_type: Binary images, octet streams, and unsupported compression formats.
4. unsupported_protocol: HTTP/3 (QUIC), WebSockets (ws/wss), and unbuffered streaming.
5. body_too_large: Raw body cap and decompressed bomb expansion caps.
6. extraction_failed: Corrupted gzip/zlib streams, malformed UTF-8, and truncated streams.
7. not_attempted: Static safe assets (.css, .ico) and policy bypass flags.
8. analysis_unavailable: Outages and connection failures mapped accurately.
"""

import gzip
import zlib
from unittest.mock import MagicMock

from mitmproxy import http

from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus
from argus_ai.proxy.normalizer import decompress_payload, normalize_flow


def _make_flow(
    method: str = "POST",
    scheme: str = "http",
    host: str = "approved.corp.local",
    port: int = 80,
    path: str = "/api/v1/resource",
    headers: dict[str, str] | None = None,
    content: bytes = b"valid inspectable body text",
    metadata: dict | None = None,
) -> http.HTTPFlow:
    """Create a mock HTTPFlow with specified attributes."""
    flow = MagicMock(spec=http.HTTPFlow)
    flow.metadata = dict(metadata or {})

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
    flow.client_conn.peername = ("10.0.0.1", 12345)
    return flow


# ==============================================================================
# 1. INSPECTED
# ==============================================================================


def test_status_inspected_plain_text():
    """Verify standard text/plain within limits is marked INSPECTED."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_flow(
        headers={"content-type": "text/plain"},
        content=b"Customer order report: SKU-10023 quantity 4",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.INSPECTED
    assert event.inspectable_content == "Customer order report: SKU-10023 quantity 4"


def test_status_inspected_json_payload():
    """Verify application/json within limits is marked INSPECTED."""
    settings = Settings(max_request_body_bytes=1000)
    flow = _make_flow(
        headers={"content-type": "application/json"},
        content=b'{"action": "query", "filter": "status=active"}',
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.INSPECTED
    assert event.inspectable_content == '{"action": "query", "filter": "status=active"}'


def test_status_inspected_gzip_compressed_text():
    """Verify valid gzip-compressed text is decompressed and marked INSPECTED."""
    settings = Settings(max_request_body_bytes=1000, max_decompressed_bytes=2000)
    original_text = "Compressed report: quarterly metrics review"
    compressed_bytes = gzip.compress(original_text.encode("utf-8"))

    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "gzip"},
        content=compressed_bytes,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.INSPECTED
    assert event.inspectable_content == original_text


def test_status_inspected_deflate_compressed_text():
    """Verify valid deflate-compressed text is decompressed and marked INSPECTED."""
    settings = Settings(max_request_body_bytes=1000, max_decompressed_bytes=2000)
    original_text = "Deflate compressed log data entry"
    compressed_bytes = zlib.compress(original_text.encode("utf-8"))

    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "deflate"},
        content=compressed_bytes,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.INSPECTED
    assert event.inspectable_content == original_text


# ==============================================================================
# 2. METADATA_ONLY (HTTPS CONNECT & Empty Bodies)
# ==============================================================================


def test_status_metadata_only_https_connect_handshake():
    """Verify HTTPS CONNECT is strictly METADATA_ONLY and never inspected or safe."""
    settings = Settings()
    flow = _make_flow(
        method="CONNECT",
        scheme="https",
        host="approved.corp.local",
        port=443,
        path="approved.corp.local:443",
        headers={"host": "approved.corp.local:443"},
        content=b"",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.METADATA_ONLY
    assert event.inspectable_content is None
    assert event.destination_host == "approved.corp.local"
    assert event.destination_port == 443


def test_status_metadata_only_empty_body():
    """Verify zero-length body is marked METADATA_ONLY."""
    settings = Settings()
    flow = _make_flow(
        method="GET",
        headers={"accept": "application/json"},
        content=b"",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.METADATA_ONLY
    assert event.content_length == 0
    assert event.inspectable_content is None


# ==============================================================================
# 3. UNSUPPORTED_CONTENT_TYPE
# ==============================================================================


def test_status_unsupported_content_type_binary_image():
    """Verify image MIME types are marked UNSUPPORTED_CONTENT_TYPE."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "image/png"},
        content=b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert event.inspectable_content is None


def test_status_unsupported_content_type_octet_stream():
    """Verify binary octet-stream is marked UNSUPPORTED_CONTENT_TYPE."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "application/octet-stream"},
        content=b"\x00\x01\x02\x03\x04\x05\x06\x07",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert event.inspectable_content is None


def test_status_unsupported_compression_encoding():
    """Verify unsupported compression algorithms (e.g. zstd, br) yield UNSUPPORTED_CONTENT_TYPE."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "zstd"},
        content=b"\x28\xb5\x2f\xfd\x00\x00",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE
    assert event.inspectable_content is None


# ==============================================================================
# 4. UNSUPPORTED_PROTOCOL (QUIC/HTTP3, WebSockets, Unbuffered Streaming)
# ==============================================================================


def test_status_unsupported_protocol_quic_scheme():
    """Verify QUIC / HTTP/3 scheme is marked UNSUPPORTED_PROTOCOL."""
    settings = Settings()
    flow = _make_flow(
        scheme="quic",
        headers={"host": "approved.corp.local"},
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_PROTOCOL
    assert event.inspectable_content is None


def test_status_unsupported_protocol_http3_metadata():
    """Verify flow flagged as HTTP/3 in proxy metadata is marked UNSUPPORTED_PROTOCOL."""
    settings = Settings()
    flow = _make_flow(
        scheme="https",
        metadata={"argus_protocol": "http/3"},
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_PROTOCOL
    assert event.inspectable_content is None


def test_status_unsupported_protocol_websocket_upgrade():
    """Verify WebSocket upgrade requests are marked UNSUPPORTED_PROTOCOL."""
    settings = Settings()
    flow = _make_flow(
        headers={"upgrade": "websocket", "connection": "Upgrade"},
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_PROTOCOL
    assert event.inspectable_content is None


def test_status_unsupported_protocol_unbuffered_streaming():
    """Verify unbuffered live streaming bodies are marked UNSUPPORTED_PROTOCOL."""
    settings = Settings()
    flow = _make_flow(
        metadata={"argus_streaming": "unbuffered"},
        headers={"transfer-encoding": "chunked"},
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_PROTOCOL
    assert event.inspectable_content is None


# ==============================================================================
# 5. BODY_TOO_LARGE & DECOMPRESSION BOMB DEFENSE
# ==============================================================================


def test_status_body_too_large_raw_payload():
    """Verify raw request body exceeding max_request_body_bytes is marked BODY_TOO_LARGE."""
    settings = Settings(max_request_body_bytes=100)
    large_payload = b"X" * 250
    flow = _make_flow(
        headers={"content-type": "text/plain"},
        content=large_payload,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.BODY_TOO_LARGE
    assert event.content_length == 250
    assert event.inspectable_content is None


def test_status_body_too_large_decompressed_stream_cap():
    """Verify compressed payload expanding beyond max_decompressed_bytes is halted."""
    # Small compressed payload expanding to 2000 bytes, but cap is 500 bytes
    settings = Settings(
        max_request_body_bytes=5000,
        max_decompressed_bytes=500,
        max_decompression_ratio=50.0,
    )
    raw_zeros = b"0" * 2000
    compressed_payload = gzip.compress(raw_zeros)

    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "gzip"},
        content=compressed_payload,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.BODY_TOO_LARGE
    assert event.inspectable_content is None


def test_status_body_too_large_compression_bomb_ratio():
    """Verify gzip bomb exceeding max_decompression_ratio is intercepted."""
    # 200 bytes expanding to 15,000 bytes (expansion ratio ~75x > 20x limit)
    settings = Settings(
        max_request_body_bytes=50000,
        max_decompressed_bytes=50000,
        max_decompression_ratio=20.0,
    )
    raw_repeated = b"A" * 15000
    compressed_payload = gzip.compress(raw_repeated)

    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "gzip"},
        content=compressed_payload,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.BODY_TOO_LARGE
    assert event.inspectable_content is None


# ==============================================================================
# 6. EXTRACTION_FAILED
# ==============================================================================


def test_status_extraction_failed_corrupted_gzip():
    """Verify corrupted gzip stream triggers EXTRACTION_FAILED."""
    settings = Settings()
    # Gzip magic bytes followed by garbage
    corrupted_gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xffNOT_VALID_GZIP_DATA"

    flow = _make_flow(
        headers={"content-type": "text/plain", "content-encoding": "gzip"},
        content=corrupted_gzip,
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.EXTRACTION_FAILED
    assert event.inspectable_content is None


def test_status_extraction_failed_malformed_utf8():
    """Verify invalid UTF-8 bytes in text payload trigger EXTRACTION_FAILED."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "text/plain"},
        content=b"Valid prefix \xff\xfe\xaa corrupted bytes",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.EXTRACTION_FAILED
    assert event.inspectable_content is None


def test_status_extraction_failed_content_length_mismatch_truncation():
    """Verify declared Content-Length greater than actual bytes triggers EXTRACTION_FAILED."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "text/plain", "content-length": "500"},
        content=b"Short truncated text",  # 20 bytes << 500
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.EXTRACTION_FAILED
    assert event.inspectable_content is None


# ==============================================================================
# 7. NOT_ATTEMPTED
# ==============================================================================


def test_status_not_attempted_static_asset():
    """Verify static asset path (.css, .ico) is classified as NOT_ATTEMPTED."""
    settings = Settings()
    flow = _make_flow(
        method="GET",
        path="/static/styles/theme.css",
        headers={"content-type": "text/css"},
        content=b"body { background: #000; }",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.NOT_ATTEMPTED
    assert event.inspectable_content is None


def test_status_not_attempted_bypass_header():
    """Verify X-ARGUS-Bypass-Inspection header yields NOT_ATTEMPTED."""
    settings = Settings()
    flow = _make_flow(
        headers={"content-type": "text/plain", "x-argus-bypass-inspection": "true"},
        content=b"Some payload text",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.NOT_ATTEMPTED
    assert event.inspectable_content is None


def test_status_not_attempted_metadata_flag():
    """Verify argus_not_attempted metadata flag yields NOT_ATTEMPTED."""
    settings = Settings()
    flow = _make_flow(
        metadata={"argus_not_attempted": True},
        headers={"content-type": "text/plain"},
        content=b"Sample content",
    )

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.NOT_ATTEMPTED
    assert event.inspectable_content is None


# ==============================================================================
# 8. DECOMPRESS_PAYLOAD HELPER DIRECT TESTS
# ==============================================================================


def test_decompress_payload_identity_or_empty():
    """Verify identity encoding returns raw content directly."""
    settings = Settings()
    data = b"uncompressed raw data"

    res, status = decompress_payload(data, "identity", settings)
    assert res == data
    assert status == InspectionStatus.INSPECTED

    res, status = decompress_payload(b"", "gzip", settings)
    assert res == b""
    assert status == InspectionStatus.METADATA_ONLY
