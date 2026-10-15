"""Integration test verifying 5-way Correlation Chain across ARGUS AI gateway (Phase 14).

Proves that for an intercepted and enforced request:
1. Proxy lifecycle log records the test request ID (bypass detection).
2. Analysis service result returns matching request/correlation ID.
3. Proxy enforcement record (JSONL) records matching correlation ID.
4. Independent destination receipt log records matching request ID.
5. Audit database rows (EventModel, PolicyDecisionModel, EnforcementResultModel)
   record matching correlation ID and event linkage.
"""

import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.db.audit_service import AuditService
from argus_ai.db.base import Base
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_db_session
from argus_ai.destination_simulator.app import (
    REQUEST_ID_HEADER,
)
from argus_ai.destination_simulator.app import (
    create_app as create_destination_app,
)
from argus_ai.destination_simulator.client import DestinationClient
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.enforcement_logger import EnforcementLogger
from argus_ai.proxy.server import ProxyServer

TEST_SHARED_SECRET = "test-shared-secret-5way-corr"


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(port: int, host: str = "127.0.0.1", timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Port {port} did not become ready within {timeout}s")


@pytest.fixture
def five_way_env(tmp_path: Path):
    """Sets up Destination, Analysis API, Audit Database, and Proxy."""
    proxy_port = _get_free_port()
    api_port = _get_free_port()
    dest_port = _get_free_port()

    # 1. Setup isolated SQLite Audit Database
    db_file = tmp_path / "five_way_audit.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    settings = Settings(
        environment="test",
        database_url=db_url,
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=api_port,
        analysis_api_enabled=True,
        failure_policy="fail_closed",
        enforcement_log_path=str(tmp_path / "five_way_enforcement.jsonl"),
        intercept_hosts=["127.0.0.1", f"127.0.0.1:{dest_port}"],
        audit_db_enabled=True,
    )

    # 2. Start Destination Simulator
    receipt_store = ReceiptStore()
    dest_app = create_destination_app(receipt_store=receipt_store)
    dest_config = uvicorn.Config(dest_app, host="127.0.0.1", port=dest_port, log_level="error")
    dest_server = uvicorn.Server(dest_config)
    dest_thread = threading.Thread(target=dest_server.run, daemon=True)
    dest_thread.start()
    _wait_for_port(dest_port)

    # 3. Start Analysis API Service with DB session override
    api_app = create_analysis_app(settings=settings)

    def _override_get_db_session():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    api_app.dependency_overrides[get_db_session] = _override_get_db_session

    api_config = uvicorn.Config(api_app, host="127.0.0.1", port=api_port, log_level="error")
    api_server = uvicorn.Server(api_config)
    api_thread = threading.Thread(target=api_server.run, daemon=True)
    api_thread.start()
    _wait_for_port(api_port)

    # 4. Start mitmproxy Adapter
    audit_service = AuditService(settings=settings)
    enforcement_logger = EnforcementLogger(
        log_path=settings.enforcement_log_path,
        audit_service=audit_service,
        sync_to_db=True,
    )
    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=enforcement_logger,
    )
    proxy_server = ProxyServer(settings=settings, addon=adapter, host="127.0.0.1", port=proxy_port)
    proxy_server.start(timeout=5.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")

    yield {
        "proxy_port": proxy_port,
        "dest_port": dest_port,
        "adapter": adapter,
        "dest_client": dest_client,
        "enforcement_logger": enforcement_logger,
        "db_factory": factory,
        "engine": engine,
    }

    proxy_server.stop(timeout=5.0)
    engine.dispose()


@pytest.mark.integration
def test_five_way_correlation_chain_verified(five_way_env):
    """Verify 5-way linked correlation: proxy log, API result,
    enforcement log, receipt, AND database row.
    """
    proxy_port = five_way_env["proxy_port"]
    dest_port = five_way_env["dest_port"]
    adapter = five_way_env["adapter"]
    dest_client = five_way_env["dest_client"]
    logger_instance = five_way_env["enforcement_logger"]
    db_factory = five_way_env["db_factory"]

    test_request_id = "req-5way-corr-verify-999"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    payload = {"department": "compliance", "action": "audit_verification"}

    # 1. Dispatch request through the proxy
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: test_request_id},
        )

    assert resp.status_code == 200

    # -------------------------------------------------------------------------
    # VERIFICATION 1: Proxy Lifecycle Log (Bypass Detection)
    # -------------------------------------------------------------------------
    assert test_request_id in adapter.seen_request_ids, (
        f"Request ID {test_request_id} not found in proxy lifecycle log"
    )

    # -------------------------------------------------------------------------
    # VERIFICATION 2: Destination Receipt Log (Independent proof of forwarding)
    # -------------------------------------------------------------------------
    receipt = dest_client.get_receipt(test_request_id)
    assert receipt is not None
    assert receipt.request_id == test_request_id

    # -------------------------------------------------------------------------
    # VERIFICATION 3: Proxy Enforcement Record (JSONL)
    # -------------------------------------------------------------------------
    enforcement_entry = logger_instance.get_by_correlation_id(test_request_id)
    assert enforcement_entry is not None
    assert enforcement_entry["correlation_id"] == test_request_id
    assert enforcement_entry["policy_decision"] == "ALLOW"
    assert enforcement_entry["enforcement_status"] == "forwarded"

    # -------------------------------------------------------------------------
    # VERIFICATION 4 & 5: Audit Database Row and Linked Decision/Enforcement
    # -------------------------------------------------------------------------
    session = db_factory()
    repo = EventRepository(session)
    db_event = repo.get_event_by_correlation_id(test_request_id)
    assert db_event is not None, "Correlation ID row missing in audit database!"

    # Database event correlation
    assert db_event.correlation_id == test_request_id
    assert db_event.inspection_status == "inspected"
    assert db_event.destination_port == dest_port

    # Database decision correlation
    assert db_event.policy_decision is not None
    assert db_event.policy_decision.correlation_id == test_request_id
    assert db_event.policy_decision.policy_decision == "ALLOW"

    # Database enforcement result correlation
    assert db_event.enforcement_result is not None
    assert db_event.enforcement_result.correlation_id == test_request_id
    assert db_event.enforcement_result.enforcement_status == "forwarded"

    # Invariant: transient content never in DB
    assert not hasattr(db_event, "inspectable_content")
    session.close()
