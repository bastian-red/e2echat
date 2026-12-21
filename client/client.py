"""The chat client: identity, handshake orchestration, sessions, send/receive.

One client connects to the relay, registers its identity, joins a room, and then
maintains a pairwise end-to-end session with every other member of that room
(the mesh model). Sending a line encrypts it once per peer session and hands each
ciphertext to the relay for delivery. Receiving decrypts with the matching peer
session and surfaces an integrity failure loudly if a blob was altered.

Handshake orchestration is symmetric and order-independent. On learning about a
peer the client sends a signed ephemeral offer; on receiving a peer's offer it
sends its own (if it has not already) and derives the session keys. Both sides
converge on the same two directional keys with no leader election. The ephemeral
private key is dropped the instant the session is derived, which is what gives
the session forward secrecy.

The class is deliberately transport-driven and UI-agnostic: it takes a
:class:`~client.console.Console` for output and exposes coroutines a runner wires
into the event loop. That keeps it importable from tests without a real TTY.
"""

from __future__ import annotations

import asyncio
import os
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from client.console import Console
from crypto import identity
from crypto.handshake import HandshakeError, derive, generate_ephemeral, make_offer
from crypto.session import InvalidTag, ReplayError, Session
from protocol import envelope
from protocol.framing import read_frame, write_frame

__all__ = ["ChatClient", "default_identity_path"]


def default_identity_path() -> str:
    """Where the long-term identity seed lives by default."""
    base = os.environ.get("E2ECHAT_HOME", os.path.expanduser("~/.e2echat"))
    return os.path.join(base, "identity.key")


class ChatClient:
    """A single connected chat participant."""

    def __init__(
        self,
        ident: identity.Identity,
        name: str,
        room: str,
        host: str = "127.0.0.1",
        port: int = 8765,
        console: Optional[Console] = None,
    ):
        self.ident = ident
        self.name = name
        self.room = room
        self.host = host
        self.port = port
        self.console = console or Console()

        self.fingerprint = ident.fingerprint
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._registered = asyncio.Event()

        self.sessions: dict[str, Session] = {}  # peer_fp -> Session
        self._pending_eph: dict[str, X25519PrivateKey] = {}  # peer_fp -> ephemeral key
        self.peers: dict[str, dict] = {}  # peer_fp -> {name, id_pub}
        self._closing = False

    # -- connection ---------------------------------------------------------

    async def connect(self) -> None:
        """Open the relay connection, register the identity, and join the room."""
        self._reader, self._writer = await asyncio.open_connection(self.host, self.port)
        await self._send(envelope.register(self.ident.public_bytes, self.fingerprint, self.name))
        await self._send(envelope.join(self.room))

    async def close(self) -> None:
        self._closing = True
        if self._writer is not None:
            try:
                self._writer.close()
            except Exception:
                pass

    async def _send(self, message: dict) -> None:
        assert self._writer is not None
        await write_frame(self._writer, envelope.encode(message))

    # -- inbound loop -------------------------------------------------------

    async def receive_loop(self) -> None:
        """Read and dispatch frames from the relay until the connection ends."""
        assert self._reader is not None
        while not self._closing:
            try:
                payload = await read_frame(self._reader)
            except (asyncio.IncompleteReadError, ConnectionError):
                if not self._closing:
                    self.console.error("connection to relay lost")
                break
            try:
                message = envelope.decode(payload)
            except envelope.ProtocolError as exc:
                self.console.warn(f"dropped malformed frame: {exc}")
                continue
            await self._on_message(message)

    async def _on_message(self, message: dict) -> None:
        mtype = message.get("type")
        if mtype == envelope.REGISTERED:
            self._registered.set()
            self.console.system(f"registered as {self.name} [{self.fingerprint}]")
        elif mtype == envelope.PRESENCE:
            await self._on_presence(message)
        elif mtype == envelope.HS:
            await self._on_handshake(message)
        elif mtype == envelope.MSG:
            self._on_chat(message)
        elif mtype == envelope.ERROR:
            self.console.error(f"relay: {message.get('reason')}")

    # -- presence + handshake ----------------------------------------------

    async def _on_presence(self, message: dict) -> None:
        event = message.get("event")
        members = message.get("members", [])
        if event == "leave":
            for m in members:
                fp = m.get("fingerprint")
                if fp in self.sessions:
                    self.sessions.pop(fp, None)
                    self._pending_eph.pop(fp, None)
                    self.peers.pop(fp, None)
                    self.console.info(f"{m.get('name')} left")
            return
        # sync (full roster on join) or join (a single new peer).
        for m in members:
            fp = m.get("fingerprint")
            if not fp or fp == self.fingerprint:
                continue
            try:
                id_pub = envelope._b64d(m["id_pub"])
            except (KeyError, envelope.ProtocolError):
                continue
            # Guard: the fingerprint must actually match the advertised key.
            if identity.fingerprint(id_pub) != fp:
                self.console.warn(f"presence fingerprint mismatch for {fp}; ignored")
                continue
            self.peers[fp] = {"name": m.get("name", "?"), "id_pub": id_pub}
            if event == "join":
                self.console.info(f"{m.get('name')} joined")
            await self._ensure_offer(fp)

    async def _ensure_offer(self, peer_fp: str) -> None:
        """Send our signed handshake offer to ``peer_fp`` if we have not yet."""
        if peer_fp in self.sessions or peer_fp in self._pending_eph:
            return
        eph = generate_ephemeral()
        self._pending_eph[peer_fp] = eph
        offer = make_offer(self.ident, eph, self.room)
        await self._send(envelope.hs(self.room, self.fingerprint, peer_fp, self.name, offer))

    async def _on_handshake(self, message: dict) -> None:
        peer_fp = message.get("from_fp")
        if not isinstance(peer_fp, str):
            return
        try:
            offer = envelope.hs_offer(message)
        except envelope.ProtocolError as exc:
            self.console.warn(f"bad handshake from {peer_fp}: {exc}")
            return
        # The relay stamps from_fp; confirm it matches the signed key.
        if identity.fingerprint(offer["id_pub"]) != peer_fp:
            self.console.warn(
                f"handshake fingerprint mismatch from {peer_fp}; rejected "
                f"(possible man-in-the-middle)"
            )
            return

        await self._ensure_offer(peer_fp)  # make sure our half is out
        if peer_fp in self.sessions:
            return  # already established; ignore duplicate offer.

        eph = self._pending_eph.get(peer_fp)
        if eph is None:
            return
        try:
            keys = derive(
                self.ident, eph, self.room, offer["id_pub"], offer["eph_pub"], offer["sig"]
            )
        except HandshakeError as exc:
            self.console.error(f"handshake with {peer_fp} REJECTED: {exc}")
            return

        name = self.peers.get(peer_fp, {}).get("name", message.get("name", "?"))
        session = Session.from_handshake(self.room, self.fingerprint, peer_fp, keys)
        self.sessions[peer_fp] = session
        del self._pending_eph[peer_fp]  # drop ephemeral -> forward secrecy.
        self.console.secure(f"secure session with {name} [{peer_fp}]")
        self.console.secure(f"  verify safety number out-of-band: {session.safety_number}")

    # -- chat ---------------------------------------------------------------

    def _on_chat(self, message: dict) -> None:
        peer_fp = message.get("from_fp")
        if not isinstance(peer_fp, str):
            self.console.warn("message without a sender fingerprint; dropped")
            return
        session = self.sessions.get(peer_fp)
        if session is None:
            self.console.warn(f"message from unestablished peer {peer_fp}; dropped")
            return
        try:
            seq = int(message["seq"])
            blob = envelope.msg_blob(message)
        except (KeyError, ValueError, envelope.ProtocolError):
            self.console.warn(f"malformed message from {peer_fp}; dropped")
            return
        name = self.peers.get(peer_fp, {}).get("name", peer_fp)
        try:
            plaintext = session.decrypt(seq, blob)
        except ReplayError as exc:
            self.console.warn(f"replay from {name} dropped ({exc})")
            return
        except InvalidTag:
            self.console.error(f"INTEGRITY FAILURE: message from {name} was altered in transit")
            return
        self.console.message(name, plaintext.decode("utf-8", "replace"))

    async def say(self, text: str) -> None:
        """Encrypt ``text`` once per peer session and send each ciphertext."""
        if not self.sessions:
            self.console.warn("no secure peers yet; nothing sent")
            return
        data = text.encode("utf-8")
        for peer_fp, session in list(self.sessions.items()):
            seq, blob = session.encrypt(data)
            await self._send(envelope.msg(self.room, self.fingerprint, peer_fp, seq, blob))

    # -- commands + input loop ---------------------------------------------

    def _list_peers(self) -> None:
        if not self.sessions:
            self.console.info("no secure peers yet")
            return
        for fp, session in self.sessions.items():
            name = self.peers.get(fp, {}).get("name", "?")
            self.console.info(f"{name} [{fp}] safety={session.safety_number}")

    async def input_loop(self) -> None:
        """Read user lines; plain text is sent, ``/commands`` are handled locally."""
        self.console.info("commands: /peers  /safety  /quit   (anything else is sent to the room)")
        while not self._closing:
            line = await self.console.readline()
            if line is None:
                break
            line = line.strip()
            if not line:
                continue
            if line in ("/quit", "/exit"):
                break
            if line == "/peers" or line == "/safety":
                self._list_peers()
                continue
            if line == "/help":
                self.console.info("commands: /peers  /safety  /quit")
                continue
            if line.startswith("/"):
                self.console.warn(f"unknown command: {line}")
                continue
            await self.say(line)
        await self.close()

    async def run(self) -> None:
        """Connect and run the receive and input loops until one ends."""
        await self.connect()
        recv = asyncio.create_task(self.receive_loop())
        inp = asyncio.create_task(self.input_loop())
        done, pending = await asyncio.wait({recv, inp}, return_when=asyncio.FIRST_COMPLETED)
        await self.close()
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
