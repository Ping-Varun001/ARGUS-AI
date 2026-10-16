"""Safe logging configuration and secret redaction for ARGUS AI.

Ensures that transient inspectable content, secrets, bearer tokens, passwords,
authorization headers, and cookies are never leaked into log outputs or traces.
Supports request-ID correlation injection across log lines.
"""

import logging
import re
import time
from contextvars import ContextVar

# ContextVar for propagating correlation request ID across async/sync tasks
current_request_id: ContextVar[str | None] = ContextVar("current_request_id", default=None)


def set_request_id_context(request_id: str | None) -> None:
    """Set the current correlation request ID in the async context."""
    current_request_id.set(request_id)


# Precompiled regular expressions for redaction
REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization header: Authorization: Bearer <token> or Basic <token>
    (
        re.compile(r"(?i)(authorization\s*:\s*Bearer\s+)[A-Za-z0-9_\-\.~+/]+=*", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(authorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.~+/]+=*", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{8,}", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    # Cookie header: Cookie: session=<id>; token=<id>
    (
        re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    # Key-value secret patterns: api_key=xyz, secret="xyz", password: 'xyz'
    (
        re.compile(
            r"(?i)(api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token)"
            r"(\s*[:=]\s*['\"]?)([^'\";\s,]+)(['\"]?)",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED]\4",
    ),
    # Common token prefixes: ghp_..., sk-..., xoxb-..., etc.
    (re.compile(r"\b(sk-[A-Za-z0-9]{20,})\b"), "[REDACTED]"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{30,})\b"), "[REDACTED]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
]


def redact_sensitive_text(text: str) -> str:
    """Sanitize a text string by masking all known sensitive patterns."""
    if not text:
        return text
    sanitized = text
    for pattern, replacement in REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


class RedactionFilter(logging.Filter):
    """Logging filter that scrubs sensitive credentials and headers from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Redact the log message itself
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)

        # Redact any positional arguments passed to the log message
        if record.args:
            if isinstance(record.args, dict):
                clean_args = {
                    k: redact_sensitive_text(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
                record.args = clean_args
            elif isinstance(record.args, tuple):
                clean_args = tuple(
                    redact_sensitive_text(str(arg)) if isinstance(arg, str) else arg
                    for arg in record.args
                )
                record.args = clean_args

        return True


class RequestIdFilter(logging.Filter):
    """Logging filter that injects the current correlation request ID into LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        req_id = current_request_id.get()
        record.request_id = req_id if req_id else "-"
        return True


class UTCFormatter(logging.Formatter):
    """Log formatter that renders timestamps in UTC (ISO 8601)."""

    converter = time.gmtime

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        ct = self.converter(record.created)
        if datefmt:
            return time.strftime(datefmt, ct)
        t = time.strftime("%Y-%m-%d %H:%M:%S", ct)
        return f"{t}.{int(record.msecs):03d}Z"


def configure_logging(log_level: str = "INFO", environment: str = "development") -> None:
    """Configure structured, redacted, UTC logging for ARGUS AI."""
    level = getattr(logging, log_level.upper(), logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Remove existing handlers to avoid duplicates
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    # Standard stream handler
    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(level)

    # Attach redaction and request ID filters
    stream_handler.addFilter(RedactionFilter())
    stream_handler.addFilter(RequestIdFilter())

    format_str = "[%(asctime)s] [%(levelname)s] [req_id=%(request_id)s] [%(name)s]: %(message)s"
    formatter = UTCFormatter(fmt=format_str)
    stream_handler.setFormatter(formatter)

    root_logger.addHandler(stream_handler)

    # Specific logger for argus_ai
    argus_logger = logging.getLogger("argus_ai")
    argus_logger.setLevel(level)
