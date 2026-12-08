"""Runner script for the standalone destination simulator process.

Binds to 127.0.0.1:8081 by default.
Run via: python scripts/run_destination.py
"""

import argparse
import os
import sys
from pathlib import Path

# Ensure 'src' directory is discoverable for imports
_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import uvicorn  # noqa: E402

from argus_ai.logging_config import configure_logging  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ARGUS AI Controlled Destination Simulator.")
    parser.add_argument(
        "--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("ARGUS_DESTINATION_PORT", "8081")),
        help="Port to bind (default: 8081)",
    )
    parser.add_argument("--log-level", default="INFO", help="Logging level (default: INFO)")
    parser.add_argument(
        "--test-mode", action="store_true", default=True, help="Enable test mode for resets"
    )
    args = parser.parse_args()

    configure_logging(log_level=args.log_level)
    if args.test_mode:
        os.environ["ARGUS_ENVIRONMENT"] = "test"

    print(f"[*] Starting Controlled Destination Simulator on http://{args.host}:{args.port}")
    uvicorn.run(
        "argus_ai.destination_simulator.app:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level.lower(),
    )


if __name__ == "__main__":
    main()
