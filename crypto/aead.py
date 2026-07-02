"""Authenticated encryption (AES-256-GCM) for chat messages.

Every message blob on the wire is ``nonce || ciphertext || tag`` produced by
AES-256-GCM. GCM is an AEAD cipher: it fails loudly (``InvalidTag``) on any
tampering, a wrong key, or a mismatched AAD. That failure is exactly the
integrity indicator the chat surfaces to the user: a message that does not
decrypt was altered in transit or encrypted under the wrong session key.

The associated data (AAD) binds each ciphertext to its routing context
(room + sender fingerprint + recipient fingerprint + sequence number), so the
relay cannot replay a blob into a different conversation or reorder it without
the receiver noticing.

Nonces are a fresh 96 random bits per call (:func:`os.urandom`). At 2**32
messages the birthday bound on random 96-bit nonces is ~2**-33, far beyond any
realistic chat session, so random nonces are safe here and avoid a stateful
counter that both peers would have to keep in sync.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = ["encrypt", "decrypt", "KEY_LEN", "NONCE_LEN", "TAG_LEN", "InvalidTag"]

NONCE_LEN = 12  # 96-bit GCM nonce.
TAG_LEN = 16  # 128-bit GCM tag (appended by AESGCM).
KEY_LEN = 32  # 256-bit symmetric key.


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt ``plaintext`` under ``key``; return ``nonce || ct || tag``."""
    if len(key) != KEY_LEN:
        raise ValueError("key must be 32 bytes")
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a ``nonce || ct || tag`` blob; raise ``InvalidTag`` on any tamper."""
    if len(key) != KEY_LEN:
        raise ValueError("key must be 32 bytes")
    if len(blob) < NONCE_LEN + TAG_LEN:
        # Too short to even hold a GCM tag: treat as tampered.
        raise InvalidTag("ciphertext too short")
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad)
