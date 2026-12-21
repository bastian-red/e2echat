"""The wire contract: message types and their JSON (de)serialization.

Both the relay and the client import this module and nothing of each other, so
it is the single boundary contract between them. A payload is a JSON object with
a ``type`` field plus type-specific fields. Raw-bytes fields (public keys,
signatures, ciphertext) are base64-encoded because JSON has no byte type.

The relay only ever reads *routing* fields (``type``, ``room``, ``to_fp``,
``from_fp``, presence names). It never needs, and this contract never exposes to
it, a plaintext field: message bodies exist only as the opaque ``blob`` of a
``MSG``, which is AES-256-GCM ciphertext the relay has no key for.

Message types
-------------
* ``REGISTER``   client -> relay: announce identity pubkey, fingerprint, name.
* ``REGISTERED`` relay -> client: registration acknowledged.
* ``JOIN``       client -> relay: join a room.
* ``PRESENCE``   relay -> client: current room membership / a join or leave event.
* ``HS``         client -> relay -> peer: a signed handshake offer (see crypto.handshake).
* ``MSG``        client -> relay -> peer: an encrypted message blob for one recipient.
* ``ERROR``      relay -> client: a routing or protocol error, human-readable reason.
"""

from __future__ import annotations

import base64
import json

__all__ = [
    "ProtocolError",
    "encode",
    "decode",
    "REGISTER",
    "REGISTERED",
    "JOIN",
    "PRESENCE",
    "HS",
    "MSG",
    "ERROR",
    "register",
    "registered",
    "join",
    "presence",
    "hs",
    "msg",
    "error",
    "hs_offer",
    "msg_blob",
    "member",
]

REGISTER = "register"
REGISTERED = "registered"
JOIN = "join"
PRESENCE = "presence"
HS = "hs"
MSG = "msg"
ERROR = "error"


class ProtocolError(Exception):
    """Raised on a malformed frame or a missing/invalid field."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except (ValueError, AttributeError) as exc:
        raise ProtocolError("invalid base64 field") from exc


# -- transport (de)serialization -------------------------------------------


def encode(message: dict) -> bytes:
    """Serialize a message dict to a compact JSON payload."""
    return json.dumps(message, separators=(",", ":")).encode("utf-8")


def decode(payload: bytes) -> dict:
    """Parse a JSON payload into a message dict; raise on anything malformed."""
    try:
        message = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProtocolError("malformed JSON payload") from exc
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise ProtocolError("payload missing string 'type'")
    return message


# -- typed builders --------------------------------------------------------


def register(id_pub: bytes, fingerprint: str, name: str) -> dict:
    return {"type": REGISTER, "id_pub": _b64e(id_pub), "fingerprint": fingerprint, "name": name}


def registered(fingerprint: str) -> dict:
    return {"type": REGISTERED, "fingerprint": fingerprint}


def join(room: str) -> dict:
    return {"type": JOIN, "room": room}


def member(id_pub: bytes, fingerprint: str, name: str) -> dict:
    """A single room-member descriptor used inside a PRESENCE message."""
    return {"id_pub": _b64e(id_pub), "fingerprint": fingerprint, "name": name}


def presence(room: str, event: str, members: list[dict]) -> dict:
    return {"type": PRESENCE, "room": room, "event": event, "members": members}


def hs(room: str, from_fp: str, to_fp: str, name: str, offer: dict) -> dict:
    """A handshake offer routed from ``from_fp`` to ``to_fp`` within ``room``.

    ``offer`` is the dict returned by :func:`crypto.handshake.make_offer` with
    raw-bytes ``id_pub``, ``eph_pub`` and ``sig``.
    """
    return {
        "type": HS,
        "room": room,
        "from_fp": from_fp,
        "to_fp": to_fp,
        "name": name,
        "id_pub": _b64e(offer["id_pub"]),
        "eph_pub": _b64e(offer["eph_pub"]),
        "sig": _b64e(offer["sig"]),
    }


def msg(room: str, from_fp: str, to_fp: str, seq: int, blob: bytes) -> dict:
    return {
        "type": MSG,
        "room": room,
        "from_fp": from_fp,
        "to_fp": to_fp,
        "seq": seq,
        "blob": _b64e(blob),
    }


def error(reason: str) -> dict:
    return {"type": ERROR, "reason": reason}


# -- typed accessors for byte fields ---------------------------------------


def hs_offer(message: dict) -> dict:
    """Extract the raw-bytes handshake offer from an ``HS`` message."""
    try:
        return {
            "id_pub": _b64d(message["id_pub"]),
            "eph_pub": _b64d(message["eph_pub"]),
            "sig": _b64d(message["sig"]),
        }
    except KeyError as exc:
        raise ProtocolError(f"HS missing field {exc}") from exc


def msg_blob(message: dict) -> bytes:
    """Extract the raw ciphertext blob from a ``MSG`` message."""
    try:
        return _b64d(message["blob"])
    except KeyError as exc:
        raise ProtocolError(f"MSG missing field {exc}") from exc
