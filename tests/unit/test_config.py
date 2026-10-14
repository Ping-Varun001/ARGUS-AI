"""Unit tests for ARGUS AI configuration validation and secret masking."""

import pytest
from pydantic import ValidationError

from argus_ai.config import Settings, get_settings


@pytest.mark.unit
def test_default_settings():
    """Verify default configuration values."""
    settings = Settings()
    assert settings.environment == "development"
    assert settings.log_level == "INFO"
    assert settings.proxy_host == "127.0.0.1"
    assert settings.proxy_port == 8080
    assert settings.analysis_api_host == "127.0.0.1"
    assert settings.analysis_api_port == 8000
    assert settings.failure_policy == "fail_closed"
    assert settings.request_id_header == "X-ARGUS-Request-ID"
    assert settings.session_id_header == "X-ARGUS-Session-ID"
    assert settings.max_request_body_bytes == 1_048_576
    assert settings.analysis_timeout_seconds == 5.0


@pytest.mark.unit
def test_environment_variable_override(monkeypatch):
    """Verify settings correctly load from environment variables."""
    monkeypatch.setenv("ARGUS_ENVIRONMENT", "test")
    monkeypatch.setenv("ARGUS_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("ARGUS_PROXY_PORT", "8888")
    monkeypatch.setenv("ARGUS_ANALYSIS_API_PORT", "9999")
    monkeypatch.setenv("ARGUS_FAILURE_POLICY", "fail_open")
    monkeypatch.setenv("ARGUS_ANALYSIS_TIMEOUT_SECONDS", "10.5")

    settings = Settings()
    assert settings.environment == "test"
    assert settings.log_level == "DEBUG"
    assert settings.proxy_port == 8888
    assert settings.analysis_api_port == 9999
    assert settings.failure_policy == "fail_open"
    assert settings.analysis_timeout_seconds == 10.5


@pytest.mark.unit
@pytest.mark.security
def test_secret_redaction_in_repr_and_str():
    """Verify api_key and admin_api_key are masked in str and repr."""
    raw_secret = "super-secret-token-12345"
    settings = Settings(api_key=raw_secret, admin_api_key=raw_secret)

    # Neither str() nor repr() must leak the raw secret
    assert raw_secret not in str(settings.api_key)
    assert raw_secret not in repr(settings.api_key)
    assert raw_secret not in str(settings.admin_api_key)
    assert raw_secret not in repr(settings.admin_api_key)
    assert raw_secret not in repr(settings)

    # The secret is only retrieved via get_secret_value()
    assert settings.api_key.get_secret_value() == raw_secret
    assert settings.admin_api_key.get_secret_value() == raw_secret


@pytest.mark.unit
def test_invalid_ports():
    """Verify out-of-range ports raise ValidationError."""
    with pytest.raises(ValidationError):
        Settings(proxy_port=0)

    with pytest.raises(ValidationError):
        Settings(proxy_port=70000)

    with pytest.raises(ValidationError):
        Settings(analysis_api_port=-1)

    with pytest.raises(ValidationError):
        Settings(analysis_api_port=65536)


@pytest.mark.unit
def test_invalid_body_bytes():
    """Verify non-positive max_request_body_bytes raises ValidationError."""
    with pytest.raises(ValidationError):
        Settings(max_request_body_bytes=0)

    with pytest.raises(ValidationError):
        Settings(max_request_body_bytes=-500)


@pytest.mark.unit
def test_invalid_timeout():
    """Verify non-positive timeout raises ValidationError."""
    with pytest.raises(ValidationError):
        Settings(analysis_timeout_seconds=0)

    with pytest.raises(ValidationError):
        Settings(analysis_timeout_seconds=-1.0)


@pytest.mark.unit
def test_invalid_failure_policy():
    """Verify invalid failure_policy raises ValidationError."""
    with pytest.raises(ValidationError):
        Settings(failure_policy="unsupported_mode")  # type: ignore


@pytest.mark.unit
def test_empty_api_key():
    """Verify empty api_key raises ValidationError."""
    with pytest.raises(ValidationError):
        Settings(api_key="")


@pytest.mark.unit
def test_get_settings_cached():
    """Verify get_settings returns a cached instance."""
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2
