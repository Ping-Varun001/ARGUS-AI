"""Unit and integration tests for the independent destination simulator.

Tests direct receipt, metadata recording, payload exclusion, lookup,
health, reset security, and the positive-control absence verification standard.
"""

import hashlib

import pytest
from fastapi.testclient import TestClient

from argus_ai.destination_simulator.app import create_app
from argus_ai.destination_simulator.client import (
    AbsenceVerificationStatus,
    DestinationClient,
)
from argus_ai.destination_simulator.receipt_store import ReceiptStore


@pytest.fixture
def test_app():
    """Create a fresh destination simulator app in test mode."""
    store = ReceiptStore(is_test_mode=True)
    return create_app(receipt_store=store, is_test_mode=True)


@pytest.fixture
def prod_app():
    """Create a fresh destination simulator app outside test mode (test_mode=False)."""
    store = ReceiptStore(is_test_mode=False)
    return create_app(receipt_store=store, is_test_mode=False)


@pytest.fixture
def client(test_app):
    """Create an in-memory HTTP client for test_app."""
    with TestClient(test_app) as http_client:
        yield DestinationClient(base_url="http://testserver", client=http_client)


@pytest.fixture
def prod_client(prod_app):
    """Create an in-memory HTTP client for prod_app."""
    with TestClient(prod_app) as http_client:
        yield DestinationClient(base_url="http://testserver", client=http_client)


@pytest.mark.unit
def test_health_check(client):
    """Verify health endpoint indicates healthy status."""
    assert client.is_healthy() is True


@pytest.mark.unit
def test_direct_receipt_success(client):
    """Verify direct synthetic request is recorded in receipt store."""
    req_id = "test-req-direct-001"
    body = b"synthetic test request payload"
    expected_hash = hashlib.sha256(body).hexdigest()

    resp = client.send_synthetic_request(request_id=req_id, payload=body)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "received"
    assert data["request_id"] == req_id
    assert data["payload_sha256"] == expected_hash
    assert data["payload_size_bytes"] == len(body)

    # Verify lookup endpoint retrieves the record
    receipt = client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    assert receipt.payload_sha256 == expected_hash
    assert receipt.payload_size_bytes == len(body)
    assert receipt.method == "POST"


@pytest.mark.unit
def test_missing_request_id_returns_400(client):
    """Verify request without X-ARGUS-Request-ID header is rejected."""
    resp = client._client.post("/destination/synthetic", content=b"payload")
    assert resp.status_code == 400
    assert "Missing required X-ARGUS-Request-ID header" in resp.json()["detail"]


@pytest.mark.unit
def test_lookup_unknown_id_returns_404(client):
    """Verify querying an unrecorded request ID returns 404."""
    receipt = client.get_receipt("non-existent-request-id-999")
    assert receipt is None

    raw_resp = client._client.get("/destination/receipts/non-existent-request-id-999")
    assert raw_resp.status_code == 404


@pytest.mark.unit
@pytest.mark.security
def test_raw_payload_not_stored(client):
    """Verify raw sensitive payload is NOT stored in receipt record or repr."""
    req_id = "test-secret-payload-002"
    sensitive_text = "CONFIDENTIAL_PAYLOAD_TOKEN_ABC_9999"

    resp = client.send_synthetic_request(request_id=req_id, payload=sensitive_text)
    assert resp.status_code == 200

    receipt = client.get_receipt(req_id)
    assert receipt is not None

    # Raw string must NOT appear in receipt model dump, repr, or string conversion
    receipt_str = str(receipt.model_dump())
    assert sensitive_text not in receipt_str
    assert sensitive_text not in repr(receipt)

    # Only the cryptographic hash and size exist
    assert receipt.payload_sha256 == hashlib.sha256(sensitive_text.encode()).hexdigest()
    assert receipt.payload_size_bytes == len(sensitive_text.encode())


@pytest.mark.unit
@pytest.mark.security
def test_sensitive_headers_redacted_in_receipt(client):
    """Verify Authorization, Cookie, and API keys are redacted in stored headers."""
    req_id = "test-headers-redaction-003"
    headers = {
        "Authorization": "Bearer super-secret-bearer-token-12345",
        "Cookie": "session_id=confidential_session_token_6789",
        "X-Custom-Header": "safe-custom-value",
    }

    resp = client.send_synthetic_request(request_id=req_id, payload=b"test", headers=headers)
    assert resp.status_code == 200

    receipt = client.get_receipt(req_id)
    assert receipt is not None

    # Sensitive headers must be sanitized
    assert receipt.headers.get("authorization") == "[REDACTED]"
    assert receipt.headers.get("cookie") == "[REDACTED]"
    assert "super-secret-bearer-token" not in str(receipt.headers)
    assert "confidential_session_token" not in str(receipt.headers)
    assert receipt.headers.get("x-custom-header") == "safe-custom-value"


@pytest.mark.unit
def test_duplicate_request_id_updates_receipt(client):
    """Verify duplicate request ID updates stored record cleanly."""
    req_id = "test-duplicate-004"
    client.send_synthetic_request(request_id=req_id, payload=b"initial payload")
    client.send_synthetic_request(request_id=req_id, payload=b"updated payload")

    receipt = client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.payload_sha256 == hashlib.sha256(b"updated payload").hexdigest()


@pytest.mark.unit
def test_reset_store_permitted_in_test_mode(client):
    """Verify reset clears store when test mode is enabled."""
    client.send_synthetic_request(request_id="req-to-be-reset", payload=b"test")
    assert client.get_receipt("req-to-be-reset") is not None

    # Reset store
    success = client.reset_store()
    assert success is True

    # Assert receipt is cleared
    assert client.get_receipt("req-to-be-reset") is None


@pytest.mark.unit
def test_reset_store_forbidden_outside_test_mode(prod_client):
    """Verify reset is strictly forbidden (HTTP 403) outside test mode."""
    prod_client.send_synthetic_request(request_id="req-prod-001", payload=b"prod data")

    # Attempt reset
    success = prod_client.reset_store()
    assert success is False

    # Verify receipt was NOT deleted
    assert prod_client.get_receipt("req-prod-001") is not None


@pytest.mark.unit
def test_positive_control_confirmed_absent(client):
    """Verify positive control proves absence when target ID was never sent."""
    target_id = "target-prohibited-request-never-arrived"

    result = client.verify_absence_with_positive_control(
        target_request_id=target_id,
        poll_interval_sec=0.01,
        settle_timeout_sec=0.05,
    )

    assert result.status == AbsenceVerificationStatus.CONFIRMED_ABSENT
    assert result.target_request_id == target_id
    assert result.control_request_id is not None
    assert result.control_request_id.startswith("ctrl-")
    assert "confirmed absent" in result.reason

    # Verify the positive control itself arrived and exists in receipt log
    control_receipt = client.get_receipt(result.control_request_id)
    assert control_receipt is not None


@pytest.mark.unit
def test_positive_control_detects_received_request(client):
    """Verify helper returns RECEIVED if target ID did arrive at the destination."""
    target_id = "target-request-that-arrived"
    client.send_synthetic_request(request_id=target_id, payload=b"arrived payload")

    result = client.verify_absence_with_positive_control(
        target_request_id=target_id,
        poll_interval_sec=0.01,
        settle_timeout_sec=0.05,
    )

    assert result.status == AbsenceVerificationStatus.RECEIVED
    assert result.target_request_id == target_id
    assert result.receipt is not None
    assert result.receipt.request_id == target_id


@pytest.mark.unit
def test_positive_control_inconclusive_when_destination_dead():
    """Verify helper returns INCONCLUSIVE when destination is dead/unreachable.

    A missing receipt without a successful positive control is strictly INCONCLUSIVE,
    NEVER proof of blocking!
    """
    # Create client pointing to an unallocated non-listening port
    dead_client = DestinationClient(base_url="http://127.0.0.1:59999", timeout_seconds=0.1)

    result = dead_client.verify_absence_with_positive_control(
        target_request_id="target-inconclusive-test",
        poll_interval_sec=0.01,
        settle_timeout_sec=0.05,
    )

    # Must be INCONCLUSIVE, NOT CONFIRMED_ABSENT!
    assert result.status == AbsenceVerificationStatus.INCONCLUSIVE
    assert "Positive control check failed" in result.reason
