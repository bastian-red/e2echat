"""Integration: two clients handshake and chat through a real relay on loopback.

Proves the end-to-end property the whole project exists for: the relay routes the
message but never sees its plaintext, and both peers derive the same safety
number so they can verify no man-in-the-middle sat between them.
"""

import asyncio

from offensive._harness import LoopbackRelay, establish, make_client


def _run(coro):
    return asyncio.run(coro)


def test_two_clients_exchange_encrypted_message_relay_sees_no_plaintext():
    async def go():
        seen = []

        def observer(direction, fp, m):
            return seen.append(dict(m))

        async with LoopbackRelay(observer=observer) as relay:
            alice = make_client(relay, "alice", "lab")
            bob = make_client(relay, "bob", "lab")
            await establish(relay, alice, bob)

            # Mesh established both ways.
            assert bob.fingerprint in alice.sessions
            assert alice.fingerprint in bob.sessions

            plaintext = "the eagle lands at midnight"
            await alice.say(plaintext)
            await relay.pump(alice, bob, rounds=8)

            # Bob decrypted it.
            assert any(text == plaintext for _, text in bob.console.messages)
            # The relay's full view never contained the plaintext.
            relay_view = "".join(str(m) for m in seen)
            assert plaintext not in relay_view
            return True

    assert _run(go())


def test_both_peers_derive_same_safety_number():
    async def go():
        async with LoopbackRelay() as relay:
            alice = make_client(relay, "alice", "lab")
            bob = make_client(relay, "bob", "lab")
            await establish(relay, alice, bob)
            sa = alice.sessions[bob.fingerprint]
            sb = bob.sessions[alice.fingerprint]
            assert sa.safety_number == sb.safety_number
            return True

    assert _run(go())


def test_three_clients_full_mesh():
    async def go():
        async with LoopbackRelay() as relay:
            a = make_client(relay, "a", "lab")
            b = make_client(relay, "b", "lab")
            c = make_client(relay, "c", "lab")
            await establish(relay, a, b, c)
            for client in (a, b, c):
                assert len(client.sessions) == 2

            await a.say("hi room")
            await relay.pump(a, b, c, rounds=10)
            assert any(t == "hi room" for _, t in b.console.messages)
            assert any(t == "hi room" for _, t in c.console.messages)
            return True

    assert _run(go())


def test_register_required_before_routing():
    async def go():
        from protocol import envelope
        from protocol.framing import read_frame, write_frame

        async with LoopbackRelay() as relay:
            reader, writer = await asyncio.open_connection(relay.host, relay.port)
            # Skip REGISTER; try to route straight away.
            await write_frame(writer, envelope.encode(envelope.msg("lab", "x", "y", 0, b"blob")))
            resp = envelope.decode(await read_frame(reader))
            writer.close()
            assert resp["type"] == envelope.ERROR
            return True

    assert _run(go())
