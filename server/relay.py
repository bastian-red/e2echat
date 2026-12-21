"""The relay: an asyncio router that moves encrypted frames and never decrypts.

The relay's whole job is delivery. It learns who is online, which rooms they are
in, and where to forward each frame. It has no session key and no way to obtain
one, so a ``MSG`` blob is opaque ciphertext to it from arrival to delivery.

What the relay can see (and the README threat model states plainly): identity
public keys, fingerprints, display names, room membership, message sizes, and
timing. What it cannot see: message plaintext, session keys, or ephemeral private
keys. That gap is the end-to-end guarantee.

Anti-spoofing: the relay authenticates the fingerprint of each connection at
REGISTER by recomputing it from the supplied public key, and it stamps every
routed ``HS``/``MSG`` with that authenticated ``from_fp`` rather than trusting the
sender's claim. Even without this the crypto layer would catch a spoof (bad
signature / AAD), but stamping keeps presence and routing honest.

An optional ``observer`` callback is invoked for every frame the relay handles,
so the offensive eavesdrop demo can dump exactly what a malicious operator would
see. It is a read-only hook and defaults to off.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Callable, Optional

from crypto import identity
from protocol import envelope
from protocol.framing import FrameError, read_frame, write_frame

__all__ = ["Relay", "serve"]

log = logging.getLogger("e2echat.relay")

# observer(direction, fingerprint, message_dict) -> None
Observer = Callable[[str, Optional[str], dict], None]


class _Conn:
    """Per-connection state the relay tracks."""

    __slots__ = ("writer", "fingerprint", "name", "id_pub", "rooms")

    def __init__(self, writer: asyncio.StreamWriter):
        self.writer = writer
        self.fingerprint: Optional[str] = None
        self.name: str = ""
        self.id_pub: bytes = b""
        self.rooms: set[str] = set()


class Relay:
    """A single relay instance. Reusable and independently testable."""

    def __init__(self, observer: Optional[Observer] = None):
        self._clients: dict[str, _Conn] = {}  # fingerprint -> connection
        self._rooms: dict[str, set[str]] = {}  # room -> set of fingerprints
        self._observer = observer

    # -- lifecycle ----------------------------------------------------------

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Serve one client connection until it disconnects."""
        conn = _Conn(writer)
        peer = writer.get_extra_info("peername")
        try:
            while True:
                try:
                    payload = await read_frame(reader)
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                except FrameError as exc:
                    await self._send(conn, envelope.error(str(exc)))
                    break
                await self._dispatch(conn, payload)
        finally:
            await self._drop(conn)
            with_close = writer
            try:
                with_close.close()
            except Exception:  # pragma: no cover - best-effort close
                pass
            log.info("connection closed: %s (%s)", conn.fingerprint, peer)

    async def _dispatch(self, conn: _Conn, payload: bytes) -> None:
        try:
            message = envelope.decode(payload)
        except envelope.ProtocolError as exc:
            await self._send(conn, envelope.error(f"bad frame: {exc}"))
            return

        mtype = message["type"]
        if self._observer is not None:
            self._observer("recv", conn.fingerprint, message)

        if mtype == envelope.REGISTER:
            await self._on_register(conn, message)
        elif conn.fingerprint is None:
            await self._send(conn, envelope.error("register before anything else"))
        elif mtype == envelope.JOIN:
            await self._on_join(conn, message)
        elif mtype in (envelope.HS, envelope.MSG):
            await self._on_route(conn, message)
        else:
            await self._send(conn, envelope.error(f"unknown type: {mtype}"))

    # -- handlers -----------------------------------------------------------

    async def _on_register(self, conn: _Conn, message: dict) -> None:
        offer = message.get("id_pub")
        name = message.get("name")
        if not isinstance(offer, str) or not isinstance(name, str):
            await self._send(conn, envelope.error("register needs id_pub and name"))
            return
        try:
            id_pub = envelope._b64d(offer)
            identity.public_from_bytes(id_pub)  # validate it is a real key
        except Exception:
            await self._send(conn, envelope.error("register id_pub invalid"))
            return
        # Authoritative fingerprint: recomputed from the key, not trusted.
        fp = identity.fingerprint(id_pub)
        if fp in self._clients and self._clients[fp] is not conn:
            await self._send(conn, envelope.error("fingerprint already connected"))
            return
        conn.fingerprint = fp
        conn.name = name
        conn.id_pub = id_pub
        self._clients[fp] = conn
        await self._send(conn, envelope.registered(fp))
        log.info("registered %s as %s", fp, name)

    async def _on_join(self, conn: _Conn, message: dict) -> None:
        room = message.get("room")
        if not isinstance(room, str) or not room:
            await self._send(conn, envelope.error("join needs a room"))
            return
        me_fp = conn.fingerprint
        assert me_fp is not None  # _dispatch only routes authenticated connections here
        members = self._rooms.setdefault(room, set())
        members.add(me_fp)
        conn.rooms.add(room)

        # Tell the joiner the current membership so it can start handshakes.
        roster = [self._member(fp) for fp in members if fp in self._clients]
        await self._send(conn, envelope.presence(room, "sync", roster))

        # Tell everyone else this peer joined.
        me = [self._member(me_fp)]
        await self._broadcast(room, envelope.presence(room, "join", me), exclude=me_fp)

    async def _on_route(self, conn: _Conn, message: dict) -> None:
        to_fp = message.get("to_fp")
        room = message.get("room")
        if not isinstance(to_fp, str) or not isinstance(room, str):
            await self._send(conn, envelope.error("route needs room and to_fp"))
            return
        if room not in conn.rooms:
            await self._send(conn, envelope.error(f"not joined to room {room}"))
            return
        target = self._clients.get(to_fp)
        if target is None or room not in target.rooms:
            await self._send(conn, envelope.error(f"recipient {to_fp} not in room"))
            return
        # Stamp the authenticated sender; never trust the claimed from_fp.
        message["from_fp"] = conn.fingerprint
        if self._observer is not None:
            self._observer("route", conn.fingerprint, message)
        await self._send(target, message)

    # -- helpers ------------------------------------------------------------

    def _member(self, fp: str) -> dict:
        c = self._clients[fp]
        return envelope.member(c.id_pub, fp, c.name)  # fp is the key it is stored under

    async def _broadcast(self, room: str, message: dict, exclude: Optional[str] = None) -> None:
        for fp in list(self._rooms.get(room, ())):
            if fp == exclude:
                continue
            target = self._clients.get(fp)
            if target is not None:
                await self._send(target, message)

    async def _send(self, conn: _Conn, message: dict) -> None:
        try:
            await write_frame(conn.writer, envelope.encode(message))
        except (ConnectionError, RuntimeError):
            pass  # peer went away; _drop cleans up on its read loop exit.

    async def _drop(self, conn: _Conn) -> None:
        if conn.fingerprint is None:
            return
        self._clients.pop(conn.fingerprint, None)
        for room in list(conn.rooms):
            members = self._rooms.get(room)
            if not members:
                continue
            members.discard(conn.fingerprint)
            await self._broadcast(
                room,
                envelope.presence(
                    room, "leave", [{"fingerprint": conn.fingerprint, "name": conn.name}]
                ),
            )
            if not members:
                self._rooms.pop(room, None)


async def serve(
    host: str = "127.0.0.1", port: int = 8765, observer: Optional[Observer] = None
) -> None:
    """Run a relay until cancelled. Binds ``host:port`` and serves forever."""
    relay = Relay(observer=observer)
    server = await asyncio.start_server(relay.handle, host, port)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    log.info("relay listening on %s", addrs)
    print(f"e2echat relay listening on {addrs}")
    async with server:
        await server.serve_forever()
