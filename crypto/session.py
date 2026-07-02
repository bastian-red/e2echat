"""A per-peer encrypted session: directional keys, sequence numbers, replay guard.

One :class:`Session` object represents the secure channel between this client and
exactly one peer, established by a completed handshake (:mod:`crypto.handshake`).
It owns the two directional keys and enforces two integrity properties on top of
AES-256-GCM:

* **Per-field AAD binding** - every ciphertext is authenticated against its
  routing context (room, sender fingerprint, recipient fingerprint, sequence
  number). The relay cannot move a blob into another room, relabel who sent it,
  or reorder it without the receiver's decrypt failing.
* **Monotonic sequence numbers** - each side numbers its outgoing messages from
  zero. The receiver accepts a message only if its sequence number is strictly
  greater than the last one accepted, so a replayed or reordered blob is rejected
  before it is even decrypted.

A failed decrypt (``InvalidTag``) or a replay (:class:`ReplayError`) is the
integrity indicator the UI surfaces to the user.
"""

from __future__ import annotations

from crypto import aead
from crypto.handshake import DerivedKeys

__all__ = ["Session", "ReplayError", "InvalidTag"]

InvalidTag = aead.InvalidTag


class ReplayError(Exception):
    """Raised when an incoming message's sequence number is not fresh."""


def _aad(room: str, from_fp: str, to_fp: str, seq: int) -> bytes:
    """Associated data binding a ciphertext to its routing context."""
    return f"e2echat/msg/v1|{room}|{from_fp}|{to_fp}|{seq}".encode("utf-8")


class Session:
    """Secure channel to one peer.

    Construct via :meth:`from_handshake` once a handshake has produced the
    directional keys. ``own_fp`` and ``peer_fp`` are the identity fingerprints
    used both for AAD binding and for routing on the relay.
    """

    def __init__(self, room: str, own_fp: str, peer_fp: str, keys: DerivedKeys):
        self.room = room
        self.own_fp = own_fp
        self.peer_fp = peer_fp
        self.safety_number = keys.safety_number
        self.peer_id_pub = keys.peer_id_pub
        self._send_key = keys.send_key
        self._recv_key = keys.recv_key
        self._send_seq = 0
        self._recv_seq = -1  # no message accepted yet; first must be seq 0.

    @classmethod
    def from_handshake(cls, room: str, own_fp: str, peer_fp: str,
                       keys: DerivedKeys) -> "Session":
        return cls(room, own_fp, peer_fp, keys)

    def encrypt(self, plaintext: bytes) -> tuple[int, bytes]:
        """Encrypt an outgoing message; return its ``(seq, blob)``.

        The sequence number is allocated here and increments on every call, so
        two messages never share a sequence number and thus never share AAD.
        """
        seq = self._send_seq
        aad = _aad(self.room, self.own_fp, self.peer_fp, seq)
        blob = aead.encrypt(self._send_key, plaintext, aad)
        self._send_seq += 1
        return seq, blob

    def decrypt(self, seq: int, blob: bytes) -> bytes:
        """Decrypt an incoming message from the peer.

        Raises :class:`ReplayError` if ``seq`` is not strictly greater than the
        last accepted sequence number, or ``InvalidTag`` if the ciphertext was
        tampered with or encrypted under the wrong key. The receive counter only
        advances on a fully successful decrypt, so a rejected message never
        consumes a sequence slot.
        """
        if seq <= self._recv_seq:
            raise ReplayError(
                f"stale sequence {seq} (last accepted {self._recv_seq})"
            )
        # AAD mirrors the sender: they wrote from=peer, to=us.
        aad = _aad(self.room, self.peer_fp, self.own_fp, seq)
        plaintext = aead.decrypt(self._recv_key, blob, aad)
        self._recv_seq = seq
        return plaintext
