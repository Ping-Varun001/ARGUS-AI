"""Shared test configuration and fixtures for ARGUS AI."""

import pytest

from argus_ai.config import get_settings
from argus_ai.logging_config import set_request_id_context


@pytest.fixture(autouse=True)
def reset_environment_and_caches():
    """Automatically clean environment overrides and cached settings before/after tests."""
    get_settings.cache_clear()
    set_request_id_context(None)
    yield
    get_settings.cache_clear()
    set_request_id_context(None)
