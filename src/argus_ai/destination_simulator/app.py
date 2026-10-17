"""HTTP application for the independent destination simulator.

Simulates a controlled destination accepting synthetic requests.
Operates an independent receipt log to prove whether requests actually arrived.
"""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from argus_ai.destination_simulator.receipt_store import ReceiptRecord, ReceiptStore

# Header name resolved in Owner Decision D6
REQUEST_ID_HEADER = "X-ARGUS-Request-ID"


def create_app(
    receipt_store: ReceiptStore | None = None,
    is_test_mode: bool | None = None,
) -> FastAPI:
    """Create and configure the destination simulator FastAPI application."""
    if is_test_mode is None:
        # Default test mode from environment variable
        env_mode = os.environ.get("ARGUS_ENVIRONMENT", "development").lower()
        is_test_mode = env_mode in {"test", "development"}

    store = receipt_store or ReceiptStore(is_test_mode=is_test_mode)

    app = FastAPI(
        title="ARGUS AI — Controlled Destination Simulator",
        description="Independent receipt log for request arrival verification.",
        version="0.1.0",
    )
    # Store reference on app state for retrieval
    app.state.receipt_store = store
    app.state.is_test_mode = is_test_mode

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/portal", response_class=HTMLResponse, tags=["Demo Portal"])
    async def get_demo_portal() -> HTMLResponse:
        """Serve interactive employee activity demonstration portal."""
        portal_path = Path(__file__).resolve().parent.parent.parent.parent / "portal.html"
        if portal_path.exists():
            return HTMLResponse(content=portal_path.read_text(encoding="utf-8"))
        return HTMLResponse(content="<h1>Portal file not found</h1>", status_code=404)

    @app.get("/health", tags=["Monitoring"])
    @app.get("/destination/health", tags=["Monitoring"])
    async def health_check() -> dict[str, Any]:
        """Health check endpoint proving destination availability."""
        return {
            "status": "healthy",
            "service": "destination_simulator",
            "test_mode": app.state.is_test_mode,
            "receipts_count": store.count(),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.api_route("/destination/synthetic", methods=["GET", "POST"], tags=["Destination"])
    async def accept_synthetic_request(
        request: Request,
        x_argus_request_id: str | None = Header(default=None, alias=REQUEST_ID_HEADER),
    ) -> dict[str, Any]:
        """Accept a synthetic test request and record receipt metadata."""
        if not x_argus_request_id or not x_argus_request_id.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Missing required {REQUEST_ID_HEADER} header.",
            )

        body_bytes = await request.body()
        client_ip = request.client.host if request.client else "127.0.0.1"

        # Extract headers as a dictionary
        raw_headers = dict(request.headers.items())

        # Extract query parameters
        query_params = dict(request.query_params.items())

        record = store.record(
            request_id=x_argus_request_id.strip(),
            method=request.method,
            path=str(request.url.path),
            query_params=query_params,
            headers=raw_headers,
            body_bytes=body_bytes,
            client_ip=client_ip,
        )

        return {
            "status": "received",
            "request_id": record.request_id,
            "payload_sha256": record.payload_sha256,
            "payload_size_bytes": record.payload_size_bytes,
            "timestamp": record.timestamp,
        }

    @app.api_route("/static/{file_path:path}", methods=["GET"], tags=["Static"])
    async def get_static_asset(
        file_path: str,
        request: Request,
        x_argus_request_id: str | None = Header(default=None, alias=REQUEST_ID_HEADER),
    ) -> dict[str, Any]:
        """Serve a synthetic static asset for not_attempted testing."""
        if x_argus_request_id and x_argus_request_id.strip():
            store.record(
                request_id=x_argus_request_id.strip(),
                method="GET",
                path=f"/static/{file_path}",
                query_params=dict(request.query_params.items()),
                headers=dict(request.headers.items()),
                body_bytes=b"/* static asset */",
                client_ip=request.client.host if request.client else "127.0.0.1",
            )
        return {"status": "static_asset_served", "file": file_path}

    @app.get("/destination/receipts/{request_id}", tags=["Receipts"])
    async def get_receipt(request_id: str) -> ReceiptRecord:
        """Look up an independent receipt record by request ID."""
        record = store.get(request_id)
        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No receipt record found for request ID: {request_id}",
            )
        return record

    @app.get("/destination/receipts", tags=["Receipts"])
    async def list_receipts(limit: int = 100) -> dict[str, Any]:
        """List recent independent receipts."""
        records = store.list_all(limit=limit)
        return {
            "total": store.count(),
            "limit": limit,
            "receipts": [r.model_dump() for r in records],
        }

    @app.post("/destination/reset", tags=["Admin"])
    async def reset_receipts() -> dict[str, str]:
        """Clear all stored receipts (enabled strictly in test mode)."""
        if not app.state.is_test_mode:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Receipt store reset is only permitted in test mode.",
            )
        try:
            store.reset()
        except PermissionError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

        return {"status": "reset_successful"}

    return app


# Default ASGI application instance
app = create_app()
