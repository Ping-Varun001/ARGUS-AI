"""mitmproxy script entrypoint for ARGUS AI Proxy Gateway.

Usage:
    mitmdump -s scripts/mitm_addon.py --listen-host 127.0.0.1 --listen-port 8082
"""

import sys
from pathlib import Path

# Ensure 'src' directory is in sys.path
_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from argus_ai.config import get_settings  # noqa: E402
from argus_ai.proxy.addon import ArgusProxyAdapter  # noqa: E402

settings = get_settings()
addons = [
    ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
    )
]
