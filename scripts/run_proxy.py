"""Runner script for the standalone ARGUS AI Proxy Gateway process.

Binds to 127.0.0.1:8080 by default.
Run via: python scripts/run_proxy.py
"""

import argparse
import sys
import time
from pathlib import Path

# Ensure 'src' directory is discoverable for imports
_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from argus_ai.config import get_settings  # noqa: E402
from argus_ai.logging_config import configure_logging  # noqa: E402
from argus_ai.proxy.addon import ArgusProxyAdapter  # noqa: E402
from argus_ai.proxy.server import ProxyServer  # noqa: E402


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Run ARGUS AI Proxy Gateway.")
    parser.add_argument(
        "--host",
        default=settings.proxy_host,
        help=f"Host interface to bind (default: {settings.proxy_host})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=settings.proxy_port,
        help=f"Port to bind (default: {settings.proxy_port})",
    )
    parser.add_argument(
        "--log-level",
        default=settings.log_level,
        help=f"Logging level (default: {settings.log_level})",
    )
    parser.add_argument(
        "--intercept-host",
        action="append",
        dest="intercept_hosts",
        default=None,
        help="Target host to intercept (can be repeated)",
    )
    parser.add_argument(
        "--no-analysis",
        action="store_true",
        default=False,
        help="Disable Analysis API enforcement and operate in pure forwarding mode",
    )
    args = parser.parse_args()

    configure_logging(log_level=args.log_level, environment=settings.environment)

    adapter = ArgusProxyAdapter(
        settings=settings,
        intercept_hosts=args.intercept_hosts,
        enable_analysis=not args.no_analysis,
    )

    server = ProxyServer(
        settings=settings,
        addon=adapter,
        host=args.host,
        port=args.port,
    )

    print(f"[*] Starting ARGUS AI Proxy Gateway on http://{args.host}:{args.port}")
    print(f"[*] Analysis Enforcement: {'ENABLED' if not args.no_analysis else 'DISABLED'}")
    server.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping Proxy Gateway...")
    finally:
        server.stop()
        print("[*] Proxy Gateway stopped cleanly.")


if __name__ == "__main__":
    main()
