"""AES-256-GCM AEAD: roundtrip identity and universal tamper rejection."""

import os

import pytest

from crypto import aead


def test_roundtrip_identity():
    key = os.urandom(aead.KEY_LEN)
    for n in (0, 1, 15, 16, 200):
        pt = os.urandom(n)
        assert aead.decrypt(key, aead.encrypt(key, pt)) == pt


def test_aad_binds_context():
    key = os.urandom(aead.KEY_LEN)
    blob = aead.encrypt(key, b"secret", aad=b"room-a")
    # Right AAD decrypts, a different AAD is rejected.
    assert aead.decrypt(key, blob, aad=b"room-a") == b"secret"
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(key, blob, aad=b"room-b")


def test_wrong_key_rejected():
    blob = aead.encrypt(os.urandom(aead.KEY_LEN), b"secret")
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(os.urandom(aead.KEY_LEN), blob)


def test_every_single_byte_tamper_rejected():
    key = os.urandom(aead.KEY_LEN)
    blob = aead.encrypt(key, b"a representative payload", aad=b"aad")
    for i in range(len(blob)):
        m = bytearray(blob)
        m[i] ^= 0x01
        with pytest.raises(aead.InvalidTag):
            aead.decrypt(key, bytes(m), aad=b"aad")


def test_truncated_ciphertext_rejected():
    key = os.urandom(aead.KEY_LEN)
    with pytest.raises(aead.InvalidTag):
        aead.decrypt(key, b"too-short")


def test_key_length_enforced():
    with pytest.raises(ValueError):
        aead.encrypt(b"short", b"x")
    with pytest.raises(ValueError):
        aead.decrypt(b"short", b"x" * 40)
