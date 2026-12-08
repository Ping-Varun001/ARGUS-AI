"""Process and lifecycle management for the ARGUS AI mitmproxy Gateway.

Provides ProxyServer to run DumpMaster on a background thread with an
isolated event loop, supporting programmatic startup, shutdown, and tests.
"""

import asyncio
import logging
import socket
import threading
import time
from typing import Any

from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

from argus_ai.config import Settings, get_settings
from argus_ai.proxy.addon import ArgusProxyAdapter

logger = logging.getLogger("argus_ai.proxy.server")


def _find_free_port(host: str = "127.0.0.1") -> int:
    """Find and return an available ephemeral TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def create_proxy_master(
    settings: Settings | None = None,
    addon: ArgusProxyAdapter | None = None,
    host: str | None = None,
    port: int | None = None,
    confdir: str | None = None,
    ssl_insecure: bool = False,
    loop: asyncio.AbstractEventLoop | None = None,
) -> tuple[DumpMaster, ArgusProxyAdapter]:
    """Create and configure a DumpMaster instance with ArgusProxyAdapter."""
    cfg = settings or get_settings()
    bind_host = host or cfg.proxy_host
    bind_port = port if port is not None else cfg.proxy_port

    adapter = addon or ArgusProxyAdapter(settings=cfg)
    opts_kwargs: dict[str, Any] = {
        "listen_host": bind_host,
        "listen_port": bind_port,
        "ssl_insecure": ssl_insecure,
    }
    if confdir:
        opts_kwargs["confdir"] = confdir

    opts = options.Options(**opts_kwargs)

    ev_loop = loop or asyncio.get_event_loop()
    master = DumpMaster(opts, loop=ev_loop, with_termlog=False)
    if ec := master.addons.get("errorcheck"):
        master.addons.remove(ec)
    master.addons.add(adapter)
    return master, adapter


class ProxyServer:
    """Manages the mitmproxy gateway background execution lifecycle."""

    def __init__(
        self,
        settings: Settings | None = None,
        addon: ArgusProxyAdapter | None = None,
        host: str | None = None,
        port: int | None = None,
        confdir: str | None = None,
        ssl_insecure: bool = False,
    ) -> None:
        self.settings = settings or get_settings()
        self.host = host or self.settings.proxy_host
        # If port is 0 or None, allocate a free port
        if port == 0 or port is None:
            self.port = _find_free_port(self.host)
        else:
            self.port = port

        self.confdir = confdir
        self.ssl_insecure = ssl_insecure
        self.addon = addon or ArgusProxyAdapter(settings=self.settings, listen_port=self.port)
        self.loop: asyncio.AbstractEventLoop | None = None
        self.master: DumpMaster | None = None
        self.thread: threading.Thread | None = None
        self._started = False

    @property
    def is_running(self) -> bool:
        """Return True if proxy server is running and actively listening."""
        return self._started and self.addon.is_running

    def start(self, timeout: float = 10.0) -> None:
        """Start the mitmproxy DumpMaster in a background thread and wait for readiness."""
        if self._started:
            return

        self.loop = asyncio.new_event_loop()
        opts_kwargs: dict[str, Any] = {
            "listen_host": self.host,
            "listen_port": self.port,
            "ssl_insecure": self.ssl_insecure,
        }
        if self.confdir:
            opts_kwargs["confdir"] = self.confdir

        opts = options.Options(**opts_kwargs)

        self.master = DumpMaster(opts, loop=self.loop, with_termlog=False)
        if ec := self.master.addons.get("errorcheck"):
            self.master.addons.remove(ec)
        self.master.addons.add(self.addon)

        def _run_loop() -> None:
            assert self.loop is not None
            assert self.master is not None
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(self.master.run())

        self.thread = threading.Thread(
            target=_run_loop,
            daemon=True,
            name=f"argus-proxy-{self.port}",
        )
        self.thread.start()

        # Bounded polling until socket is listening and addon marks is_running
        deadline = time.monotonic() + timeout
        ready = False
        while time.monotonic() < deadline:
            if self.addon.is_running:
                ready = True
                break
            try:
                with socket.create_connection((self.host, self.port), timeout=0.1):
                    if self.addon.is_running:
                        ready = True
                        break
            except OSError:
                pass
            time.sleep(0.05)

        if not ready:
            self.stop()
            raise TimeoutError(
                f"Proxy server on {self.host}:{self.port} failed to start within {timeout}s"
            )

        self._started = True
        logger.info("Proxy server ready on http://%s:%s", self.host, self.port)

    def stop(self, timeout: float = 5.0) -> None:
        """Shut down the mitmproxy DumpMaster and terminate the background thread."""
        if not self._started and not self.thread:
            return

        if self.master:
            self.master.shutdown()

        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=timeout)

        if self.loop and self.loop.is_running():
            self.loop.stop()

        import mitmproxy.ctx

        if getattr(mitmproxy.ctx, "master", None) is self.master:
            setattr(mitmproxy.ctx, "master", None)  # noqa: B010

        self._started = False
        logger.info("Proxy server on http://%s:%s cleanly stopped", self.host, self.port)

    def __enter__(self) -> "ProxyServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
