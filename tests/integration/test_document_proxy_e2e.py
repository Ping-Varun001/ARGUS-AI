"""Live integration tests for Phase 13 PDF and DOCX document proxy enforcement.

Verifies the complete end-to-end network flow:
Test Client -> mitmproxy Proxy Gateway -> Analysis API (/api/v1/analyze)
                                       -> Controlled Destination Simulator

Proves:
1. Safe PDF upload: ALLOW decision -> forwarded upstream -> destination receipt exists.
2. Prohibited PDF upload: BLOCK decision -> refused before upstream connection ->
   destination receipt confirmed absent via positive control check.
3. Safe DOCX upload: ALLOW decision -> forwarded upstream -> destination receipt exists.
4. Prohibited DOCX upload: BLOCK decision -> refused before upstream connection ->
   destination receipt confirmed absent via positive control check.
5. Multipart form-data upload with multiple files containing prohibited marker:
   refused before upstream connection -> receipt confirmed absent.
6. Prohibited marker residing ONLY in document metadata: refused -> receipt confirmed absent.
7. Prohibited marker residing ONLY in document filename: refused -> receipt confirmed absent.
8. Every request ID appears in proxy logs (verifying no proxy bypass).
"""

import io
import socket
import threading
import time
import uuid
from collections.abc import Generator
from pathlib import Path

import docx
import httpx
import pymupdf
import pytest
import uvicorn

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.destination_simulator.app import REQUEST_ID_HEADER, create_app
from argus_ai.destination_simulator.client import (
    AbsenceVerificationStatus,
    DestinationClient,
)
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.enforcement_logger import EnforcementLogger
from argus_ai.proxy.server import ProxyServer

TEST_SHARED_SECRET = "test-phase-13-shared-secret-key-444"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _get_free_port() -> int:
    """Allocate an unused local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    """Poll until a local TCP port is accepting connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Port 127.0.0.1:{port} failed to become ready within {timeout}s")


# -----------------------------------------------------------------------------
# Document Generators
# -----------------------------------------------------------------------------


def make_pdf(pages: list[str], title: str | None = None) -> bytes:
    doc = pymupdf.open()
    for p_text in pages:
        p = doc.new_page()
        if p_text:
            p.insert_text((50, 50), p_text)
    if title:
        meta = doc.metadata or {}
        meta["title"] = title
        doc.set_metadata(meta)
    data = doc.tobytes()
    doc.close()
    return data


def make_docx(paragraphs: list[str], author: str | None = None) -> bytes:
    doc = docx.Document()
    for p in paragraphs:
        doc.add_paragraph(p)
    if author:
        doc.core_properties.author = author
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def make_multipart_body(files: list[tuple[str, str, bytes, str]]) -> tuple[bytes, str]:
    boundary = f"----ArgusE2EBoundary{uuid.uuid4().hex[:12]}"
    lines: list[bytes] = []
    for fieldname, filename, data, mime in files:
        lines.append(f"--{boundary}".encode("latin-1"))
        lines.append(
            f'Content-Disposition: form-data; name="{fieldname}"; filename="{filename}"'.encode(
                "latin-1"
            )
        )
        lines.append(f"Content-Type: {mime}".encode("latin-1"))
        lines.append(b"")
        lines.append(data)
    lines.append(f"--{boundary}--".encode("latin-1"))
    lines.append(b"")
    body = b"\r\n".join(lines)
    content_type = f"multipart/form-data; boundary={boundary}"
    return body, content_type


# -----------------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------------


@pytest.fixture(scope="module")
def destination_simulator() -> Generator[tuple[ReceiptStore, int], None, None]:
    """Run Destination Simulator on a dedicated TCP port."""
    dest_port = _get_free_port()
    store = ReceiptStore(is_test_mode=True)
    app = create_app(receipt_store=store, is_test_mode=True)

    config = uvicorn.Config(app, host="127.0.0.1", port=dest_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"dest-sim-p13-{dest_port}")
    thread.start()

    _wait_for_port(dest_port)
    yield store, dest_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture(scope="module")
def analysis_service() -> Generator[int, None, None]:
    """Run live FastAPI Analysis API with real detectors and agents on a dedicated port."""
    api_port = _get_free_port()
    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        analysis_api_port=api_port,
        analysis_timeout_seconds=5.0,
    )
    app = create_analysis_app(settings=settings)

    config = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"analysis-api-p13-{api_port}")
    thread.start()

    _wait_for_port(api_port)
    yield api_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def proxy_env(
    destination_simulator: tuple[ReceiptStore, int],
    analysis_service: int,
    tmp_path: Path,
) -> Generator[tuple[ProxyServer, ArgusProxyAdapter, DestinationClient, int, int], None, None]:
    """Run live mitmproxy gateway connected to Analysis API and Destination Simulator."""
    _, dest_port = destination_simulator
    api_port = analysis_service
    proxy_port = _get_free_port()
    enforcement_log_file = tmp_path / "enforcement.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=api_port,
        failure_policy="fail_closed",
        analysis_api_enabled=True,
        enforcement_log_path=str(enforcement_log_file),
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
        ],
    )

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=logger_instance,
    )

    server = ProxyServer(
        settings=settings,
        addon=adapter,
        host="127.0.0.1",
        port=proxy_port,
    )
    server.start(timeout=5.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")

    yield server, adapter, dest_client, proxy_port, dest_port

    server.stop(timeout=5.0)


# -----------------------------------------------------------------------------
# End-to-End Tests
# -----------------------------------------------------------------------------


@pytest.mark.integration
def test_safe_pdf_upload_forwarded_with_receipt(proxy_env):
    """1. Safe PDF: ALLOW decision -> forwarded upstream -> receipt exists."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-safe-pdf-001"

    pdf_bytes = make_pdf(["Quarterly benign balance sheet and revenue report."])
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=pdf_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="balance_sheet.pdf"',
            },
        )

    assert resp.status_code == 200

    # Verify independent destination receipt confirms forwarding
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id

    # Verify proxy recorded request ID (no proxy bypass)
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_prohibited_pdf_upload_blocked_receipt_absent(proxy_env):
    """2. Prohibited PDF: BLOCK decision -> refused with 403 -> receipt confirmed absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-proh-pdf-002"

    pdf_bytes = make_pdf(["Confidential export: TEST_POLICY_TRIGGER_BLOCK is contained."])
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=pdf_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="confidential.pdf"',
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert "blocked" in body["detail"].lower()

    # Positive control check confirms destination is reachable and receipt is absent
    verification = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert verification.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert verification.target_request_id == req_id
    assert verification.control_request_id is not None

    # Verify proxy recorded request ID (no proxy bypass)
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_safe_docx_upload_forwarded_with_receipt(proxy_env):
    """3. Safe DOCX: ALLOW decision -> forwarded upstream -> receipt exists."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-safe-docx-003"

    docx_bytes = make_docx(["Quarterly operations review document."])
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=docx_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": DOCX_MIME,
                "Content-Disposition": 'attachment; filename="operations.docx"',
            },
        )

    assert resp.status_code == 200

    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_prohibited_docx_upload_blocked_receipt_absent(proxy_env):
    """4. Prohibited DOCX: BLOCK decision -> refused with 403 -> receipt confirmed absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-proh-docx-004"

    docx_bytes = make_docx(["Classified data: TEST_POLICY_TRIGGER_BLOCK present."])
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=docx_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": DOCX_MIME,
                "Content-Disposition": 'attachment; filename="classified.docx"',
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert "blocked" in body["detail"].lower()

    verification = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert verification.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_multipart_upload_with_prohibited_document_blocked(proxy_env):
    """5. Multipart upload with safe DOCX + prohibited PDF: refused with 403 -> receipt absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-multi-proh-005"

    safe_docx = make_docx(["Benign executive summary."])
    proh_pdf = make_pdf(["Restricted data: TEST_POLICY_TRIGGER_BLOCK"])

    body, ct = make_multipart_body(
        [
            ("summary", "summary.docx", safe_docx, DOCX_MIME),
            ("attachment", "leak.pdf", proh_pdf, "application/pdf"),
        ]
    )
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=body,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": ct,
            },
        )

    assert resp.status_code == 403
    body_json = resp.json()
    assert body_json["policy_decision"] == "BLOCK"
    assert "blocked" in body_json["detail"].lower()

    verification = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert verification.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_prohibited_marker_only_in_metadata_blocked(proxy_env):
    """6. Prohibited marker ONLY in PDF metadata title: refused with 403 -> receipt absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-meta-proh-006"

    # Body is clean, but metadata title is the prohibited marker
    pdf_bytes = make_pdf(
        pages=["Completely clean quarterly balance sheet text."],
        title="TEST_POLICY_TRIGGER_BLOCK",
    )
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=pdf_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="report.pdf"',
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert "blocked" in body["detail"].lower()

    verification = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert verification.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_prohibited_marker_only_in_filename_blocked(proxy_env):
    """7. Prohibited marker ONLY in uploaded filename: refused with 403 -> receipt absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-doc-e2e-fn-proh-007"

    # Body is clean, but filename is TEST_POLICY_TRIGGER_BLOCK_report.pdf
    pdf_bytes = make_pdf(pages=["Completely clean quarterly revenue statement."])
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=8.0) as client:
        resp = client.post(
            dest_url,
            content=pdf_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="TEST_POLICY_TRIGGER_BLOCK.pdf"',
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert "blocked" in body["detail"].lower()

    verification = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert verification.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert req_id in adapter.seen_request_ids
