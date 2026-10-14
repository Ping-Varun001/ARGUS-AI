"""Client library and positive-control helper for destination simulator.

Implements the mandatory enforcement proof standard:
Before concluding 'blocked because no receipt', the client must send a positive
control request to prove the destination is healthy and accepting traffic, then
poll for the target ID across a bounded settle interval.
A missing receipt without a successful positive control is strictly INCONCLUSIVE.
"""

import time
import uuid
from enum import Enum

import httpx
from pydantic import BaseModel

from argus_ai.destination_simulator.app import REQUEST_ID_HEADER
from argus_ai.destination_simulator.receipt_store import ReceiptRecord


class AbsenceVerificationStatus(str, Enum):
    """Outcomes for target request absence verification."""

    CONFIRMED_ABSENT = "confirmed_absent"
    RECEIVED = "received"
    INCONCLUSIVE = "inconclusive"


class AbsenceVerificationResult(BaseModel):
    """Detailed result of positive-control absence verification."""

    status: AbsenceVerificationStatus
    target_request_id: str
    control_request_id: str | None = None
    settle_time_seconds: float = 0.0
    reason: str
    receipt: ReceiptRecord | None = None


class DestinationClient:
    """Client for querying the destination simulator and verifying receipt/absence."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8081",
        client: httpx.Client | None = None,
        timeout_seconds: float = 2.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._client = client or httpx.Client(base_url=self.base_url, timeout=timeout_seconds)

    def is_healthy(self) -> bool:
        """Query destination health endpoint."""
        try:
            resp = self._client.get("/health")
            return resp.status_code == 200 and resp.json().get("status") == "healthy"
        except (httpx.RequestError, httpx.HTTPStatusError):
            return False

    def send_synthetic_request(
        self,
        request_id: str,
        payload: bytes | str = b"",
        headers: dict[str, str] | None = None,
        path: str = "/destination/synthetic",
    ) -> httpx.Response:
        """Send a synthetic request to the destination simulator with request ID header."""
        req_headers = dict(headers or {})
        req_headers[REQUEST_ID_HEADER] = request_id

        content = payload.encode("utf-8") if isinstance(payload, str) else payload
        return self._client.post(path, content=content, headers=req_headers)

    def get_receipt(self, request_id: str) -> ReceiptRecord | None:
        """Query destination for receipt record by request ID."""
        try:
            resp = self._client.get(f"/destination/receipts/{request_id}")
            if resp.status_code == 200:
                return ReceiptRecord.model_validate(resp.json())
            return None
        except (httpx.RequestError, httpx.HTTPStatusError):
            return None

    def reset_store(self) -> bool:
        """Trigger test-mode reset on receipt store."""
        try:
            resp = self._client.post("/destination/reset")
            return resp.status_code == 200
        except (httpx.RequestError, httpx.HTTPStatusError):
            return False

    def verify_absence_with_positive_control(
        self,
        target_request_id: str,
        poll_interval_sec: float = 0.05,
        settle_timeout_sec: float = 0.5,
    ) -> AbsenceVerificationResult:
        """Verify request absence using a positive control check and bounded settle polling.

        Algorithm:
        1. Positive Control Check: Send a unique control request to the destination.
           Assert receipt of control request. If destination fails or is unreachable,
           return INCONCLUSIVE (absence of target ID cannot be proven).
        2. Bounded Settle Polling: Poll for target_request_id across settle_timeout_sec.
           If target arrives, return RECEIVED (not blocked).
           If target never arrives after settle_timeout_sec, return CONFIRMED_ABSENT.
        """
        control_id = f"ctrl-{uuid.uuid4().hex[:12]}"
        start_time = time.monotonic()

        # Step 1: Positive Control Check
        try:
            ctrl_resp = self.send_synthetic_request(
                request_id=control_id,
                payload=b"positive_control_ping",
            )
            if ctrl_resp.status_code != 200:
                return AbsenceVerificationResult(
                    status=AbsenceVerificationStatus.INCONCLUSIVE,
                    target_request_id=target_request_id,
                    control_request_id=control_id,
                    reason=f"Positive control returned non-200 status: {ctrl_resp.status_code}",
                )

            ctrl_receipt = self.get_receipt(control_id)
            if not ctrl_receipt:
                return AbsenceVerificationResult(
                    status=AbsenceVerificationStatus.INCONCLUSIVE,
                    target_request_id=target_request_id,
                    control_request_id=control_id,
                    reason="Positive control request was sent but receipt lookup failed.",
                )
        except Exception as exc:
            return AbsenceVerificationResult(
                status=AbsenceVerificationStatus.INCONCLUSIVE,
                target_request_id=target_request_id,
                control_request_id=control_id,
                reason=f"Positive control check failed with network/client error: {exc}",
            )

        # Step 2: Bounded Settle Polling for target_request_id
        deadline = start_time + settle_timeout_sec
        while time.monotonic() < deadline:
            target_receipt = self.get_receipt(target_request_id)
            if target_receipt is not None:
                elapsed = time.monotonic() - start_time
                return AbsenceVerificationResult(
                    status=AbsenceVerificationStatus.RECEIVED,
                    target_request_id=target_request_id,
                    control_request_id=control_id,
                    settle_time_seconds=elapsed,
                    reason=f"Target request ID arrived at destination after {elapsed:.3f}s.",
                    receipt=target_receipt,
                )
            time.sleep(poll_interval_sec)

        # Step 3: Check once more after loop
        final_receipt = self.get_receipt(target_request_id)
        elapsed = time.monotonic() - start_time
        if final_receipt is not None:
            return AbsenceVerificationResult(
                status=AbsenceVerificationStatus.RECEIVED,
                target_request_id=target_request_id,
                control_request_id=control_id,
                settle_time_seconds=elapsed,
                reason=f"Target request ID arrived at destination after {elapsed:.3f}s.",
                receipt=final_receipt,
            )

        # Confirmed absent
        return AbsenceVerificationResult(
            status=AbsenceVerificationStatus.CONFIRMED_ABSENT,
            target_request_id=target_request_id,
            control_request_id=control_id,
            settle_time_seconds=elapsed,
            reason=(
                f"Target request ID {target_request_id} confirmed absent after "
                f"successful positive control and {elapsed:.3f}s bounded settle polling."
            ),
        )
