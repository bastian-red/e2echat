"""Ed25519 identity: persistence, file mode, fingerprint and safety-number rules."""

import os
import stat

from crypto import identity


def test_save_load_roundtrip(tmp_path):
    path = str(tmp_path / "id.key")
    a = identity.Identity.generate()
    a.save(path)
    b = identity.Identity.load(path)
    assert a.public_bytes == b.public_bytes
    assert a.fingerprint == b.fingerprint
    # The reloaded key still signs verifiably.
    sig = b.sign(b"msg")
    identity.public_from_bytes(a.public_bytes).verify(sig, b"msg")


def test_saved_key_is_0600(tmp_path):
    path = str(tmp_path / "id.key")
    identity.Identity.generate().save(path)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600


def test_load_or_create_is_idempotent(tmp_path):
    path = str(tmp_path / "sub" / "id.key")
    first = identity.Identity.load_or_create(path)
    second = identity.Identity.load_or_create(path)
    assert first.public_bytes == second.public_bytes


def test_fingerprint_stable_and_distinct():
    a = identity.Identity.generate()
    assert a.fingerprint == identity.fingerprint(a.public)
    assert a.fingerprint == identity.fingerprint(a.public_bytes)
    b = identity.Identity.generate()
    assert a.fingerprint != b.fingerprint


def test_safety_number_symmetric():
    a = identity.Identity.generate().public_bytes
    b = identity.Identity.generate().public_bytes
    # Same for both peers regardless of ordering.
    assert identity.safety_number(a, b) == identity.safety_number(b, a)


def test_safety_number_changes_with_identity():
    a = identity.Identity.generate().public_bytes
    b = identity.Identity.generate().public_bytes
    c = identity.Identity.generate().public_bytes
    assert identity.safety_number(a, b) != identity.safety_number(a, c)
