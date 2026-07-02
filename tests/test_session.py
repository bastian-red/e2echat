"""Session: encrypt/decrypt across a channel, replay and reorder rejection."""

import pytest

from crypto import identity
from crypto.handshake import derive, generate_ephemeral, make_offer
from crypto.session import InvalidTag, ReplayError, Session

ROOM = "lab"


def _pair():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa, ob = make_offer(a, ea, ROOM), make_offer(b, eb, ROOM)
    ka = derive(a, ea, ROOM, ob["id_pub"], ob["eph_pub"], ob["sig"])
    kb = derive(b, eb, ROOM, oa["id_pub"], oa["eph_pub"], oa["sig"])
    sa = Session.from_handshake(ROOM, a.fingerprint, b.fingerprint, ka)
    sb = Session.from_handshake(ROOM, b.fingerprint, a.fingerprint, kb)
    return sa, sb


def test_message_roundtrip():
    sa, sb = _pair()
    seq, blob = sa.encrypt(b"hello")
    assert seq == 0
    assert sb.decrypt(seq, blob) == b"hello"


def test_sequence_numbers_increment():
    sa, sb = _pair()
    for expected in range(5):
        seq, blob = sa.encrypt(b"m")
        assert seq == expected
        assert sb.decrypt(seq, blob) == b"m"


def test_replay_rejected():
    sa, sb = _pair()
    seq, blob = sa.encrypt(b"once")
    assert sb.decrypt(seq, blob) == b"once"
    with pytest.raises(ReplayError):
        sb.decrypt(seq, blob)


def test_reordered_message_rejected():
    sa, sb = _pair()
    _, blob0 = sa.encrypt(b"zero")
    seq1, blob1 = sa.encrypt(b"one")
    assert sb.decrypt(seq1, blob1) == b"one"
    # blob0 (seq 0) now arrives late; it is stale relative to accepted seq 1.
    with pytest.raises(ReplayError):
        sb.decrypt(0, blob0)


def test_tampered_ciphertext_rejected_without_advancing_seq():
    sa, sb = _pair()
    seq, blob = sa.encrypt(b"payload")
    bad = bytearray(blob)
    bad[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        sb.decrypt(seq, bytes(bad))
    # The rejected message did not consume the sequence slot; the real one lands.
    assert sb.decrypt(seq, blob) == b"payload"


def test_wrong_direction_does_not_decrypt():
    # A message a peer sent must not decrypt when replayed back to itself:
    # send-key != recv-key guarantees this.
    sa, _ = _pair()
    seq, blob = sa.encrypt(b"mine")
    with pytest.raises(InvalidTag):
        sa.decrypt(seq + 1, blob)
