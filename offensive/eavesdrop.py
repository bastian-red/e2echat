"""Offensive demo: what a malicious relay operator can and cannot see.

Runs a real relay with an observer attached that records every frame the server
handles, then drives two clients through a full handshake and an exchange of
secret messages. Afterwards it prints the relay's-eye view and proves two things:

* The relay sees rich **metadata**: who registered, display names, fingerprints,
  room membership, message sizes, and timing. End-to-end encryption does not hide
  this, and pretending otherwise is dishonest. Traffic analysis is a real attack.
* The relay never sees **plaintext**. The secret strings the clients exchanged do
  not appear anywhere in what the server observed; message bodies are only ever
  the opaque base64 ciphertext of a ``MSG``.

Run it: ``python -m offensive.eavesdrop``  (own-lab only).
"""

from __future__ import annotations

import asyncio

from offensive._harness import LoopbackRelay, make_client

SECRETS = ["meet at the safehouse at 0300", "the password is hunter2"]


async def _run() -> dict:
    seen: list[dict] = []

    def observer(direction: str, fp, message: dict) -> None:
        # Copy so later mutation (relay stamping from_fp) does not rewrite history.
        seen.append({"direction": direction, "by": fp, "message": dict(message)})

    async with LoopbackRelay(observer=observer) as relay:
        alice = make_client(relay, "alice", "lab")
        bob = make_client(relay, "bob", "lab")
        await alice.connect()
        await bob.connect()
        await relay.pump_until(lambda: alice.sessions and bob.sessions, alice, bob)

        for secret in SECRETS:
            await alice.say(secret)
        await relay.pump(alice, bob, rounds=6)

        await alice.close()
        await bob.close()

    return {"seen": seen, "secrets": SECRETS}


def analyze(result: dict) -> dict:
    """Turn the observed frames into a verdict. Pure, so tests can assert on it."""
    seen = result["seen"]
    secrets = result["secrets"]
    blob = "".join(str(s["message"]) for s in seen)

    leaked = [s for s in secrets if s in blob]
    metadata = {
        "frames_observed": len(seen),
        "types": sorted({s["message"]["type"] for s in seen}),
        "names": sorted({s["message"].get("name") for s in seen
                         if s["message"].get("name")}),
        "rooms": sorted({s["message"].get("room") for s in seen
                         if s["message"].get("room")}),
        "msg_frames": sum(1 for s in seen if s["message"]["type"] == "msg"),
    }
    return {"plaintext_leaked": leaked, "metadata_visible": metadata}


def main() -> int:
    result = asyncio.run(_run())
    verdict = analyze(result)

    print("=== offensive: malicious relay eavesdrop ===\n")
    print("Secrets the clients exchanged (never given to the relay):")
    for s in result["secrets"]:
        print(f"  - {s!r}")

    md = verdict["metadata_visible"]
    print("\nWhat the relay SAW (metadata):")
    print(f"  frames observed : {md['frames_observed']}")
    print(f"  frame types     : {md['types']}")
    print(f"  display names   : {md['names']}")
    print(f"  rooms           : {md['rooms']}")
    print(f"  encrypted MSGs  : {md['msg_frames']}")

    print("\nWhat the relay could NOT read (plaintext):")
    if verdict["plaintext_leaked"]:
        print(f"  LEAK: {verdict['plaintext_leaked']}")
        print("\nRESULT: FAIL - plaintext reached the relay.")
        return 1
    print("  none - every secret string is absent from the relay's view.")
    print("\nRESULT: PASS - the relay routed ciphertext it cannot read, but it")
    print("        did learn who talked to whom, when, and how much. That")
    print("        metadata is the honest limit of end-to-end encryption.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
