"""Policy loader and validation functions for ARGUS AI.

Rejects malformed JSON, missing fields, conflicting destination lists,
and incomplete inspection matrices with descriptive, loud errors.
"""

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from argus_ai.policy.defaults import create_default_policy
from argus_ai.policy.schema import (
    MandatorySafeguardError,
    PolicyConfig,
    validate_mandatory_safeguards,
)


class PolicyLoadError(ValueError):
    """Raised when a policy configuration fails syntax, schema, or invariant validation."""


def load_policy_from_dict(
    data: dict[str, Any], enforce_safeguards: bool = True
) -> PolicyConfig:
    """Validate and instantiate a PolicyConfig from a dictionary."""
    try:
        policy = PolicyConfig.model_validate(data)
    except ValidationError as err:
        raise PolicyLoadError(f"Policy configuration validation failed: {err}") from err
    if enforce_safeguards:
        try:
            validate_mandatory_safeguards(policy)
        except MandatorySafeguardError as err:
            raise PolicyLoadError(f"Policy mandatory safeguard failure: {err}") from err
    return policy


def load_policy_from_json(
    json_content: str, enforce_safeguards: bool = True
) -> PolicyConfig:
    """Validate and instantiate a PolicyConfig from raw JSON text."""
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as err:
        raise PolicyLoadError(f"Invalid JSON syntax in policy configuration: {err}") from err
    return load_policy_from_dict(data, enforce_safeguards=enforce_safeguards)


def load_policy_from_file(file_path: Path | str) -> PolicyConfig:
    """Read, parse, and validate a policy configuration file."""
    path = Path(file_path)
    if not path.exists():
        raise PolicyLoadError(f"Policy configuration file does not exist: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        raise PolicyLoadError(f"Failed to read policy configuration file {path}: {err}") from err
    return load_policy_from_json(text)


def save_policy_to_file(policy: PolicyConfig, file_path: Path | str) -> None:
    """Serialize a validated PolicyConfig to a JSON file."""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    json_str = policy.model_dump_json(indent=2)
    path.write_text(json_str, encoding="utf-8")


def get_active_policy(custom_path: Path | str | None = None) -> PolicyConfig:
    """Retrieve active policy configuration from file if provided, otherwise default."""
    if custom_path:
        return load_policy_from_file(custom_path)
    return create_default_policy()
