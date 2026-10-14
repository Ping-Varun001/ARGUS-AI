"""Independent in-memory receipt store for destination simulator.

Stores receipt metadata and payload SHA256 hashes for correlation and proof of receipt.
Guarantees raw sensitive payloads are NOT stored in persistent or lookup state.
Provides strict test-only reset enforcement.
"""

import hashlib
import threading
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from argus_ai.logging_config import redact_sensitive_text


class ReceiptRecord(BaseModel):
    """Metadata record of an accepted request at the destination simulator."""

    request_id: str = Field(description="Unique correlation request ID.")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC ISO 8601 timestamp when request was received.",
    )
    method: str = Field(description="HTTP method (e.g., POST, GET).")
    path: str = Field(description="Target URL path requested.")
    query_params: dict[str, str] = Field(default_factory=dict, description="URL query parameters.")
    headers: dict[str, str] = Field(default_factory=dict, description="Sanitized request headers.")
    payload_sha256: str = Field(description="SHA256 hex digest of the raw request payload body.")
    payload_size_bytes: int = Field(description="Byte size of the raw request payload body.")
    client_ip: str = Field(default="127.0.0.1", description="Client IP recorded by the server.")


class ReceiptStore:
    """Thread-safe store of received request records."""

    def __init__(self, is_test_mode: bool = False) -> None:
        self.is_test_mode = is_test_mode
        self._lock = threading.Lock()
        self._records: dict[str, ReceiptRecord] = {}

    def compute_sha256(self, body_bytes: bytes) -> str:
        """Compute SHA256 hash string for raw body bytes."""
        return hashlib.sha256(body_bytes).hexdigest()

    def sanitize_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Scrub authorization, cookies, and secrets from header values."""
        clean: dict[str, str] = {}
        for key, value in headers.items():
            lower_k = key.lower()
            if lower_k in {"authorization", "cookie", "proxy-authorization", "x-api-key"}:
                clean[key] = "[REDACTED]"
            else:
                clean[key] = redact_sensitive_text(value)
        return clean

    def record(
        self,
        request_id: str,
        method: str,
        path: str,
        query_params: dict[str, str],
        headers: dict[str, str],
        body_bytes: bytes,
        client_ip: str = "127.0.0.1",
    ) -> ReceiptRecord:
        """Record receipt of a request. Returns the stored ReceiptRecord."""
        record = ReceiptRecord(
            request_id=request_id,
            method=method.upper(),
            path=path,
            query_params=query_params,
            headers=self.sanitize_headers(headers),
            payload_sha256=self.compute_sha256(body_bytes),
            payload_size_bytes=len(body_bytes),
            client_ip=client_ip,
        )
        with self._lock:
            self._records[request_id] = record
        return record

    def get(self, request_id: str) -> ReceiptRecord | None:
        """Look up a receipt by request ID."""
        with self._lock:
            return self._records.get(request_id)

    def list_all(self, limit: int = 100) -> list[ReceiptRecord]:
        """Return list of recent receipts up to limit."""
        with self._lock:
            return list(self._records.values())[:limit]

    def count(self) -> int:
        """Return total count of recorded receipts."""
        with self._lock:
            return len(self._records)

    def reset(self) -> None:
        """Clear all stored receipts. Disallowed outside test mode."""
        if not self.is_test_mode:
            raise PermissionError("Receipt store reset is only permitted when is_test_mode=True.")
        with self._lock:
            self._records.clear()
