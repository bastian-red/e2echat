"""In-process loopback harness: a real relay + real clients over localhost.

Shared by the offensive demos and the integration tests. It starts an actual
asyncio relay on an ephemeral port and connects real :class:`ChatClient`
instances to it over loopback TCP, so the handshake, framing, and routing are
exercised end to end (not mocked). Clients use a :class:`QuietConsole` that
captures output instead of printing, so tests can assert on what a user saw.
"""

from __future__ import annotations

import asyncio
from typing import Callable, Optional

from client.client import ChatClient
from client.console import Console
from crypto import identity
from server.relay import Relay


class QuietConsole(Console):
    """A console that records events instead of printing to a TTY."""

    def __init__(self):
        super().__init__(use_color=False)
        self.messages: list[tuple[str, str]] = []
        self.secures: list[str] = []
        self.warns: list[str] = []
        self.errors: list[str] = []

    def message(self, sender: str, text: str) -> None:
        self.messages.append((sender, text))

    def secure(self, text: str) -> None:
        self.secures.append(text)

    def warn(self, text: str) -> None:
        self.warns.append(text)

    def error(self, text: str) -> None:
        self.errors.append(text)

    def info(self, text: str) -> None:  # swallow chatter
        pass

    def system(self, text: str) -> None:
        pass

    async def readline(self):  # never used in headless mode
        await asyncio.Event().wait()
        return None


class LoopbackRelay:
    """Async context manager running a relay on an ephemeral loopback port."""

    def __init__(self, observer: Optional[Callable] = None):
        self.observer = observer
        self.host = "127.0.0.1"
        self.port: Optional[int] = None
        self.relay: Optional[Relay] = None
        self._server: Optional[asyncio.Server] = None
        self._tasks: dict[int, asyncio.Task] = {}
        self._clients: dict[int, ChatClient] = {}

    async def __aenter__(self) -> "LoopbackRelay":
        self.relay = Relay(observer=self.observer)
        self._server = await asyncio.start_server(self.relay.handle, self.host, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc) -> None:
        for task in self._tasks.values():
            task.cancel()
        for task in self._tasks.values():
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        # Python 3.12+ made Server.wait_closed() also wait for every accepted
        # connection to close, not just the listening socket. Close each
        # client's transport first or wait_closed() below hangs forever.
        for client in self._clients.values():
            await client.close()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _ensure_running(self, *clients: ChatClient) -> None:
        for c in clients:
            self._clients[id(c)] = c
            if id(c) not in self._tasks:
                self._tasks[id(c)] = asyncio.create_task(c.receive_loop())

    async def pump_until(
        self, cond: Callable[[], bool], *clients: ChatClient, timeout: float = 3.0
    ) -> None:
        """Run client receive loops until ``cond()`` holds or timeout."""
        self._ensure_running(*clients)
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        while not cond():
            if loop.time() > deadline:
                raise TimeoutError("condition not met within timeout")
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.05)  # let the last frames settle.

    async def pump(self, *clients: ChatClient, rounds: int = 6) -> None:
        """Let client receive loops process for a short while."""
        self._ensure_running(*clients)
        for _ in range(rounds):
            await asyncio.sleep(0.02)


def make_client(
    relay: LoopbackRelay, name: str, room: str, ident: Optional[identity.Identity] = None
) -> ChatClient:
    """Build a headless client wired to ``relay`` with a fresh random identity."""
    ident = ident or identity.Identity.generate()
    if relay.port is None:
        raise RuntimeError("relay is not running; use it as `async with LoopbackRelay()`")
    return ChatClient(
        ident, name=name, room=room, host=relay.host, port=relay.port, console=QuietConsole()
    )


async def establish(relay: LoopbackRelay, *clients: ChatClient, timeout: float = 3.0) -> None:
    """Connect every client and wait until each has a session with all others."""
    for c in clients:
        await c.connect()
    expected = len(clients) - 1

    def all_meshed() -> bool:
        return all(len(c.sessions) >= expected for c in clients)

    await relay.pump_until(all_meshed, *clients, timeout=timeout)
