"""Signed X25519 handshake: key agreement, direction split, MITM rejection."""

import pytest

from crypto import identity
from crypto.handshake import (
    HandshakeError,
    derive,
    ephemeral_public_bytes,
    generate_ephemeral,
    make_offer,
)

ROOM = "lab"


def _exchange(a, b, room=ROOM):
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa, ob = make_offer(a, ea, room), make_offer(b, eb, room)
    ka = derive(a, ea, room, ob["id_pub"], ob["eph_pub"], ob["sig"])
    kb = derive(b, eb, room, oa["id_pub"], oa["eph_pub"], oa["sig"])
    return ka, kb


def test_both_sides_agree_on_directional_keys():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ka, kb = _exchange(a, b)
    assert ka.send_key == kb.recv_key
    assert ka.recv_key == kb.send_key
    assert ka.safety_number == kb.safety_number


def test_send_and_recv_keys_differ():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ka, kb = _exchange(a, b)
    assert ka.send_key != ka.recv_key
    assert kb.send_key != kb.recv_key


def test_independent_sessions_have_independent_keys():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    k1, _ = _exchange(a, b)
    k2, _ = _exchange(a, b)  # fresh ephemerals -> different keys.
    assert k1.send_key != k2.send_key


def test_forged_signature_rejected():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa = make_offer(a, ea, ROOM)
    oa["sig"] = b"\x00" * 64  # forge
    with pytest.raises(HandshakeError):
        derive(b, eb, ROOM, oa["id_pub"], oa["eph_pub"], oa["sig"])


def test_swapped_ephemeral_rejected():
    # Attacker keeps identity + sig but substitutes a controlled ephemeral key.
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa = make_offer(a, ea, ROOM)
    oa["eph_pub"] = ephemeral_public_bytes(generate_ephemeral())
    with pytest.raises(HandshakeError):
        derive(b, eb, ROOM, oa["id_pub"], oa["eph_pub"], oa["sig"])


def test_low_order_peer_key_rejected():
    # A peer whose ephemeral is a low-order point (all-zero X25519 key) forces an
    # all-zero shared secret. It must be rejected even though the attacker signs
    # that ephemeral with its own valid identity key.
    from crypto.handshake import transcript

    attacker = identity.Identity.generate()
    victim = identity.Identity.generate()
    zero_pub = b"\x00" * 32
    sig = attacker.sign(transcript(attacker.public_bytes, zero_pub, ROOM))
    with pytest.raises(HandshakeError):
        derive(victim, generate_ephemeral(), ROOM,
               attacker.public_bytes, zero_pub, sig)


def test_room_mismatch_breaks_signature():
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa = make_offer(a, ea, "room-a")
    # Peer expects room-b; the signature was over room-a -> rejected.
    with pytest.raises(HandshakeError):
        derive(b, eb, "room-b", oa["id_pub"], oa["eph_pub"], oa["sig"])
