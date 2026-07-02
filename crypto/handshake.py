"""Authenticated ephemeral key exchange (signed X25519) and key derivation.

The handshake is the heart of the end-to-end guarantee. It gives two properties
at once:

* **Forward secrecy** - the shared secret is derived from *ephemeral* X25519
  keys generated fresh for the session and thrown away afterwards. Compromising a
  long-term identity key later does not decrypt past traffic, because the
  ephemeral private keys that produced the session keys no longer exist.
* **Authentication** - each side signs its own ephemeral public key with its
  long-term Ed25519 identity key. A relay cannot swap in its own ephemeral key
  without also forging a signature, which it cannot do without the identity
  private key. If it instead swaps the whole identity, the fingerprints/safety
  number diverge and the humans catch it (see :mod:`crypto.identity`).

Why sign only the *own* contribution (identity + ephemeral + room) rather than a
full two-message transcript: it makes the handshake order-independent (either
side can send first) while still binding each ephemeral key to an authenticated
identity and to a specific room. That binding is what defeats an active
key-substitution attacker. This is the classic signed Diffie-Hellman shape.

Direction separation: HKDF stretches the shared secret to 64 bytes, split into
two 32-byte keys. The peer whose raw identity public key sorts *lower* uses key A
to send and key B to receive; the other peer mirrors it. Both sides agree on the
assignment with no extra negotiation, and send-key is never equal to recv-key, so
a message a peer sent can never be replayed back to it and decrypt.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto import identity as _identity

__all__ = [
    "HandshakeError",
    "DerivedKeys",
    "generate_ephemeral",
    "ephemeral_public_bytes",
    "make_offer",
    "derive",
    "transcript",
]

_HS_CONTEXT = b"e2echat/hs/v1"
_KDF_INFO = b"e2echat/keys/v1"
_KEY_LEN = 32


class HandshakeError(Exception):
    """Raised when a peer's handshake fails verification (forged/substituted)."""


class DerivedKeys:
    """Result of a completed handshake: the two directional session keys.

    ``send_key`` encrypts messages this peer sends; ``recv_key`` decrypts
    messages from the peer. ``safety_number`` is the shared out-of-band
    verification string for the two identities.
    """

    __slots__ = ("send_key", "recv_key", "peer_id_pub", "safety_number")

    def __init__(self, send_key: bytes, recv_key: bytes, peer_id_pub: bytes,
                 safety_number: str):
        self.send_key = send_key
        self.recv_key = recv_key
        self.peer_id_pub = peer_id_pub
        self.safety_number = safety_number


def generate_ephemeral() -> X25519PrivateKey:
    """Create a fresh ephemeral X25519 private key for one session."""
    return X25519PrivateKey.generate()


def ephemeral_public_bytes(eph_priv: X25519PrivateKey) -> bytes:
    """Raw 32-byte encoding of an ephemeral X25519 public key."""
    from cryptography.hazmat.primitives import serialization

    return eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def transcript(id_pub: bytes, eph_pub: bytes, room: str) -> bytes:
    """Bytes a peer signs to bind its ephemeral key to its identity and room."""
    return b"|".join([_HS_CONTEXT, id_pub, eph_pub, room.encode("utf-8")])


def make_offer(ident: _identity.Identity, eph_priv: X25519PrivateKey,
               room: str) -> dict:
    """Build this peer's signed handshake offer.

    Returns the three raw-bytes fields the wire envelope carries: the long-term
    identity public key, the ephemeral X25519 public key, and the signature over
    ``transcript(identity, ephemeral, room)``.
    """
    id_pub = ident.public_bytes
    eph_pub = ephemeral_public_bytes(eph_priv)
    sig = ident.sign(transcript(id_pub, eph_pub, room))
    return {"id_pub": id_pub, "eph_pub": eph_pub, "sig": sig}


def derive(ident: _identity.Identity, eph_priv: X25519PrivateKey, room: str,
           peer_id_pub: bytes, peer_eph_pub: bytes, peer_sig: bytes) -> DerivedKeys:
    """Verify the peer's offer and derive the two directional session keys.

    Raises :class:`HandshakeError` if the peer's signature does not validate its
    ephemeral key against its claimed identity for this room. That rejection is
    the man-in-the-middle block: an attacker cannot substitute an ephemeral key
    it can decrypt without also holding the peer's identity private key.
    """
    peer_pub = _identity.public_from_bytes(peer_id_pub)
    try:
        peer_pub.verify(peer_sig, transcript(peer_id_pub, peer_eph_pub, room))
    except InvalidSignature as exc:
        raise HandshakeError(
            "peer handshake signature invalid - identity/ephemeral mismatch "
            "(possible man-in-the-middle)"
        ) from exc

    try:
        shared = eph_priv.exchange(X25519PublicKey.from_public_bytes(peer_eph_pub))
    except ValueError as exc:
        # Malformed length or a low-order point the library refuses outright.
        raise HandshakeError(f"invalid peer ephemeral key: {exc}") from exc
    # Contributory-behaviour check (RFC 7748 s6.1): a low-order peer key forces
    # an all-zero shared secret. Reject it rather than derive keys from a value
    # the peer could have known in advance.
    if shared == b"\x00" * _KEY_LEN:
        raise HandshakeError("degenerate shared secret (low-order peer key)")

    own_id_pub = ident.public_bytes
    lo_id, hi_id = sorted((own_id_pub, peer_id_pub))
    lo_eph, hi_eph = sorted((ephemeral_public_bytes(eph_priv), peer_eph_pub))
    salt = b"|".join([_HS_CONTEXT, lo_id, hi_id, lo_eph, hi_eph, room.encode("utf-8")])

    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * _KEY_LEN,
        salt=salt,
        info=_KDF_INFO,
    ).derive(shared)
    key_a, key_b = okm[:_KEY_LEN], okm[_KEY_LEN:]

    # The lower-sorting identity sends with key A; the peer mirrors it.
    if own_id_pub < peer_id_pub:
        send_key, recv_key = key_a, key_b
    else:
        send_key, recv_key = key_b, key_a

    return DerivedKeys(
        send_key=send_key,
        recv_key=recv_key,
        peer_id_pub=peer_id_pub,
        safety_number=_identity.safety_number(own_id_pub, peer_id_pub),
    )
