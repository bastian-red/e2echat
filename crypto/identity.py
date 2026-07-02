"""Long-term Ed25519 identity keys, fingerprints, and safety numbers.

Each participant owns one persistent Ed25519 keypair. The *public* half is the
participant's stable identity: it signs every handshake so a peer can prove who
it is talking to, and it is the input to the fingerprint the two humans compare
out-of-band to detect a man-in-the-middle.

This module is pure key handling and encoding. It does no networking and never
touches a socket, so it is trivial to test and reason about.

Trust model: TOFU (trust on first use) plus manual verification. The first time
two people connect, each reads the shared *safety number* aloud (or over another
channel) and confirms it matches. If a relay tried to substitute keys, the two
safety numbers would differ and the swap is caught. This is the same idea as
Signal's safety numbers, kept deliberately small and legible.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "Identity",
    "fingerprint",
    "safety_number",
    "public_from_bytes",
]

# 32-byte raw Ed25519 public key -> hex fingerprint. Grouped into 4-char blocks
# for readability when a human compares it. Full SHA-256 is kept internally; the
# displayed form is truncated to keep the safety number short enough to read.
_FP_DISPLAY_BYTES = 16  # 128 bits of the digest shown to humans.


def _raw_public(pub: Ed25519PublicKey) -> bytes:
    """Return the 32-byte raw encoding of an Ed25519 public key."""
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_from_bytes(raw: bytes) -> Ed25519PublicKey:
    """Rebuild an Ed25519 public key from its 32-byte raw encoding."""
    return Ed25519PublicKey.from_public_bytes(raw)


def fingerprint(pub: Ed25519PublicKey | bytes) -> str:
    """Human-comparable fingerprint of an identity public key.

    Deterministic: the same key always yields the same string, and two different
    keys yield different strings with overwhelming probability (SHA-256).
    """
    raw = pub if isinstance(pub, bytes) else _raw_public(pub)
    digest = hashlib.sha256(raw).digest()[:_FP_DISPLAY_BYTES]
    hexed = digest.hex()
    return " ".join(hexed[i : i + 4] for i in range(0, len(hexed), 4))


def safety_number(pub_a: bytes, pub_b: bytes) -> str:
    """Shared verification string for a pair of peers.

    Symmetric by construction: the two raw public keys are sorted before hashing,
    so both peers compute the identical safety number regardless of who initiated
    the session. If a man-in-the-middle substituted either key, the two sides'
    safety numbers diverge and the humans catch it.
    """
    lo, hi = sorted((pub_a, pub_b))
    digest = hashlib.sha256(b"e2echat/safety/v1" + lo + hi).digest()[:_FP_DISPLAY_BYTES]
    hexed = digest.hex()
    return " ".join(hexed[i : i + 5] for i in range(0, len(hexed), 5))


class Identity:
    """A persistent Ed25519 identity keypair.

    Holds the private key in memory for signing and exposes the raw public key
    and fingerprint. Persisted as the 32-byte raw private seed with file mode
    0600 so it is not world-readable.
    """

    def __init__(self, private_key: Ed25519PrivateKey):
        self._private = private_key
        self.public = private_key.public_key()

    # -- construction -------------------------------------------------------

    @classmethod
    def generate(cls) -> "Identity":
        """Create a brand-new random identity."""
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path: str) -> "Identity":
        """Load an identity from its raw 32-byte private seed file."""
        with open(path, "rb") as fh:
            seed = fh.read()
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def load_or_create(cls, path: str) -> "Identity":
        """Load the identity at ``path``, generating and saving it if absent."""
        if os.path.exists(path):
            return cls.load(path)
        ident = cls.generate()
        ident.save(path)
        return ident

    # -- persistence --------------------------------------------------------

    def save(self, path: str) -> None:
        """Write the raw private seed to ``path`` with mode 0600."""
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        seed = self._private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Create with restrictive permissions from the start (avoid a window
        # where the seed is world-readable between write and chmod).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, seed)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)

    # -- crypto -------------------------------------------------------------

    @property
    def public_bytes(self) -> bytes:
        """Raw 32-byte encoding of this identity's public key."""
        return _raw_public(self.public)

    @property
    def fingerprint(self) -> str:
        """Human-comparable fingerprint of this identity."""
        return fingerprint(self.public)

    def sign(self, message: bytes) -> bytes:
        """Ed25519-sign ``message`` with the private identity key."""
        return self._private.sign(message)
