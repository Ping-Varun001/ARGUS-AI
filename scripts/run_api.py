"""Runner script for the standalone ARGUS AI Analysis API service.

Binds to 127.0.0.1:8000 by default.
Run via: python scripts/run_api.py
"""

import argparse
import os
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Ensure 'src' directory is discoverable for imports
_SRC_DIR = str(_PROJECT_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if "ARGUS_DATABASE_URL" not in os.environ and not (_PROJECT_ROOT / ".env").exists():
    os.environ["ARGUS_DATABASE_URL"] = "sqlite:///./data/argus_audit.db"

import uvicorn  # noqa: E402

from argus_ai.config import get_settings  # noqa: E402
from argus_ai.logging_config import configure_logging  # noqa: E402


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Run ARGUS AI Analysis API Service.")
    parser.add_argument(
        "--host",
        default=settings.analysis_api_host,
        help=f"Host interface to bind (default: {settings.analysis_api_host})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=settings.analysis_api_port,
        help=f"Port to bind (default: {settings.analysis_api_port})",
    )
    parser.add_argument(
        "--log-level",
        default=settings.log_level,
        help=f"Logging level (default: {settings.log_level})",
    )
    args = parser.parse_args()

    configure_logging(log_level=args.log_level, environment=settings.environment)

    print(f"[*] Starting ARGUS AI Analysis API on http://{args.host}:{args.port}")
    uvicorn.run(
        "argus_ai.api.app:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level.lower(),
    )


if __name__ == "__main__":
    main()
