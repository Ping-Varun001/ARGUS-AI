"""mitmproxy script entrypoint for ARGUS AI Proxy Gateway.

Usage:
    mitmdump -s scripts/mitm_addon.py --listen-host 127.0.0.1 --listen-port 8082
"""

import os
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Ensure 'src' directory is in sys.path
_SRC_DIR = str(_PROJECT_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)


def _extract_cli_listen_port(argv: list[str]) -> int | None:
    """Extract --listen-port value from mitmdump CLI arguments if present."""
    for idx, arg in enumerate(argv):
        if arg in ("--listen-port", "-p") and idx + 1 < len(argv):
            try:
                return int(argv[idx + 1])
            except ValueError:
                return None
        if arg.startswith("--listen-port="):
            try:
                return int(arg.split("=", 1)[1])
            except ValueError:
                return None
    return None


_cli_port = _extract_cli_listen_port(sys.argv)
if _cli_port is not None and "ARGUS_PROXY_PORT" not in os.environ:
    os.environ["ARGUS_PROXY_PORT"] = str(_cli_port)
if (
    os.environ.get("ARGUS_PROXY_PORT") == "8082"
    and "ARGUS_DESTINATION_PORT" not in os.environ
):
    os.environ["ARGUS_DESTINATION_PORT"] = "8080"
if "ARGUS_DATABASE_URL" not in os.environ and not (_PROJECT_ROOT / ".env").exists():
    os.environ["ARGUS_DATABASE_URL"] = "sqlite:///./data/argus_audit.db"

from argus_ai.config import get_settings  # noqa: E402
from argus_ai.proxy.addon import ArgusProxyAdapter  # noqa: E402

settings = get_settings()
addons = [
    ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        listen_port=_cli_port or settings.proxy_port,
    )
]
