"""Wire envelope: every type serializes/parses; malformed input is rejected."""

import pytest

from crypto import identity
from crypto.handshake import generate_ephemeral, make_offer
from protocol import envelope


def test_register_roundtrip():
    ident = identity.Identity.generate()
    m = envelope.register(ident.public_bytes, ident.fingerprint, "alice")
    d = envelope.decode(envelope.encode(m))
    assert d["type"] == envelope.REGISTER
    assert envelope._b64d(d["id_pub"]) == ident.public_bytes
    assert d["fingerprint"] == ident.fingerprint
    assert d["name"] == "alice"


def test_join_and_presence_roundtrip():
    ident = identity.Identity.generate()
    mem = envelope.member(ident.public_bytes, ident.fingerprint, "bob")
    p = envelope.presence("lab", "join", [mem])
    d = envelope.decode(envelope.encode(p))
    assert d["type"] == envelope.PRESENCE
    assert d["event"] == "join"
    assert d["members"][0]["fingerprint"] == ident.fingerprint


def test_hs_roundtrip_preserves_offer_bytes():
    a = identity.Identity.generate()
    offer = make_offer(a, generate_ephemeral(), "lab")
    m = envelope.hs("lab", a.fingerprint, "peer-fp", "alice", offer)
    d = envelope.decode(envelope.encode(m))
    got = envelope.hs_offer(d)
    assert got == offer


def test_msg_roundtrip_preserves_blob():
    blob = b"\x00\x01nonce+ct+tag\xff"
    m = envelope.msg("lab", "from", "to", 7, blob)
    d = envelope.decode(envelope.encode(m))
    assert d["seq"] == 7
    assert envelope.msg_blob(d) == blob


def test_malformed_json_rejected():
    with pytest.raises(envelope.ProtocolError):
        envelope.decode(b"{not json")


def test_missing_type_rejected():
    with pytest.raises(envelope.ProtocolError):
        envelope.decode(b'{"room":"lab"}')


def test_non_object_rejected():
    with pytest.raises(envelope.ProtocolError):
        envelope.decode(b'["a","b"]')


def test_bad_base64_field_rejected():
    m = envelope.msg("lab", "from", "to", 1, b"blob")
    m["blob"] = "!!!not base64!!!"
    with pytest.raises(envelope.ProtocolError):
        envelope.msg_blob(envelope.decode(envelope.encode(m)))
