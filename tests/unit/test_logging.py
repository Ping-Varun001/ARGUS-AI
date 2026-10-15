"""Unit tests for ARGUS AI safe logging and credential redaction."""

import io
import logging

import pytest

from argus_ai.logging_config import (
    RedactionFilter,
    RequestIdFilter,
    configure_logging,
    redact_sensitive_text,
    set_request_id_context,
)


@pytest.mark.unit
@pytest.mark.security
def test_redact_bearer_token():
    """Verify Bearer tokens are redacted."""
    raw = "Header Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.token"
    clean = redact_sensitive_text(raw)
    assert "[REDACTED]" in clean
    assert "eyJhbGci" not in clean


@pytest.mark.unit
@pytest.mark.security
def test_redact_basic_auth():
    """Verify Basic auth credentials are redacted."""
    raw = "Request Authorization: Basic YWRtaW46cGFzc3dvcmQxMjM="
    clean = redact_sensitive_text(raw)
    assert "[REDACTED]" in clean
    assert "YWRtaW4" not in clean


@pytest.mark.unit
@pytest.mark.security
def test_redact_cookie():
    """Verify Cookie headers are redacted."""
    raw = "Incoming Cookie: session=abc123456; secure=true; user_id=42"
    clean = redact_sensitive_text(raw)
    assert "[REDACTED]" in clean
    assert "abc123456" not in clean


@pytest.mark.unit
@pytest.mark.security
def test_redact_api_key_and_password():
    """Verify key-value secrets (api_key, password, token) are masked."""
    raw1 = "Client failed auth: api_key='secret-key-999'"
    clean1 = redact_sensitive_text(raw1)
    assert "[REDACTED]" in clean1
    assert "secret-key-999" not in clean1

    raw2 = "Database connecting with password: my_database_pass_123"
    clean2 = redact_sensitive_text(raw2)
    assert "[REDACTED]" in clean2
    assert "my_database_pass_123" not in clean2


@pytest.mark.unit
@pytest.mark.security
def test_redact_common_token_prefixes():
    """Verify common service tokens (sk-..., ghp_...) are masked."""
    token1 = "sk-1234567890abcdef1234567890"
    token2 = "ghp_1234567890abcdef1234567890abcdef"
    raw = f"Using token {token1} and github {token2}"
    clean = redact_sensitive_text(raw)
    assert "[REDACTED]" in clean
    assert "sk-1234567890" not in clean
    assert "ghp_1234567890" not in clean


@pytest.mark.unit
def test_non_sensitive_text_remains_unchanged():
    """Verify normal operational messages are not altered."""
    normal_text = "Proxy started on 127.0.0.1:8080. Routing forward to destination."
    assert redact_sensitive_text(normal_text) == normal_text


@pytest.mark.unit
@pytest.mark.security
def test_redaction_filter_in_logger():
    """Verify RedactionFilter active on a logger redacts log output."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactionFilter())
    handler.setFormatter(logging.Formatter("%(message)s"))

    logger = logging.getLogger("test_redact_logger")
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)

    logger.info("User logged in with Authorization: Bearer sensitive_token_abc")
    output = stream.getvalue()

    assert "[REDACTED]" in output
    assert "sensitive_token_abc" not in output


@pytest.mark.unit
def test_request_id_filter_context():
    """Verify RequestIdFilter attaches correlation request ID from context."""
    filter_ = RequestIdFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="test message",
        args=(),
        exc_info=None,
    )

    # When context is unset, default to "-"
    filter_.filter(record)
    assert getattr(record, "request_id", None) == "-"

    # When context is set, use context value
    set_request_id_context("REQ-TEST-UUID-9999")
    filter_.filter(record)
    assert getattr(record, "request_id", None) == "REQ-TEST-UUID-9999"


@pytest.mark.unit
def test_configure_logging_integration():
    """Verify configure_logging initializes root and argus_ai loggers without error."""
    configure_logging(log_level="DEBUG", environment="test")
    logger = logging.getLogger("argus_ai")
    assert logger.level == logging.DEBUG
