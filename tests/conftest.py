"""Shared test configuration and fixtures for ARGUS AI."""

import os

import pytest

# Ensure offline test database default
os.environ.setdefault("ARGUS_DATABASE_URL", "sqlite:///./data/test_audit.db")

from argus_ai.config import get_settings
from argus_ai.db.session import get_engine, init_db
from argus_ai.logging_config import set_request_id_context


@pytest.fixture(autouse=True)
def reset_environment_and_caches():
    """Automatically clean environment overrides and cached settings before/after tests."""
    get_settings.cache_clear()
    set_request_id_context(None)
    # Ensure test SQLite schema is ready
    engine = get_engine("sqlite:///./data/test_audit.db")
    init_db(engine)
    yield
    get_settings.cache_clear()
    set_request_id_context(None)
