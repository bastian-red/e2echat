"""Offensive demo: an active man-in-the-middle on the key exchange.

This is the lesson that justifies signing the handshake and comparing safety
numbers. A bare, unauthenticated Diffie-Hellman is wide open to an active
attacker who relays and rewrites the exchange. Our handshake closes that in two
layers, and this demo attacks both:

Attack A - swap the ephemeral key, keep the victim's identity and signature.
    Mallory wants an ephemeral key she controls so she can compute the shared
    secret. She forwards Alice's real identity and signature but substitutes her
    own ephemeral public key. Bob's ``derive`` verifies the signature over
    (identity, ephemeral, room) and it no longer matches -> ``HandshakeError``.
    The signature binds the ephemeral key to the identity, so this is caught by
    the maths alone, with no human in the loop.

Attack B - impersonate: present a fully self-signed offer under Mallory's own
    identity while claiming to be Alice. Bob's ``derive`` succeeds (the offer is
    internally consistent), so the cryptography cannot catch it. But the session
    Bob built is with Mallory's identity, so the safety number Bob computes for
    "Alice" differs from the one Alice computes for Bob. The out-of-band safety
    number comparison catches it. This is why the number exists.

Run it: ``python -m offensive.mitm``  (own-lab only).
"""

from __future__ import annotations

from crypto import identity
from crypto.handshake import (
    HandshakeError,
    derive,
    ephemeral_public_bytes,
    generate_ephemeral,
    make_offer,
)

ROOM = "lab"


def attack_a_swap_ephemeral() -> dict:
    """Mallory swaps the ephemeral key; the signature check must reject it."""
    alice = identity.Identity.generate()
    bob = identity.Identity.generate()

    eph_alice = generate_ephemeral()
    offer = make_offer(alice, eph_alice, ROOM)

    # Mallory keeps Alice's identity + signature but swaps in her own ephemeral.
    mallory_eph = generate_ephemeral()
    tampered = dict(offer)
    tampered["eph_pub"] = ephemeral_public_bytes(mallory_eph)

    eph_bob = generate_ephemeral()
    detected = False
    try:
        derive(bob, eph_bob, ROOM,
               tampered["id_pub"], tampered["eph_pub"], tampered["sig"])
    except HandshakeError:
        detected = True
    return {"attack": "swap_ephemeral", "detected_by": "signature",
            "detected": detected}


def attack_b_impersonate() -> dict:
    """Mallory self-signs as herself; the safety number must diverge."""
    alice = identity.Identity.generate()
    bob = identity.Identity.generate()
    mallory = identity.Identity.generate()

    # Bob talks to "Alice" but it is really Mallory with a valid self-signed offer.
    mallory_eph = generate_ephemeral()
    mallory_offer = make_offer(mallory, mallory_eph, ROOM)
    eph_bob = generate_ephemeral()
    keys_bob = derive(bob, eph_bob, ROOM,
                      mallory_offer["id_pub"], mallory_offer["eph_pub"],
                      mallory_offer["sig"])

    # The safety number Bob would read matches Mallory, not the real Alice.
    real_safety = identity.safety_number(bob.public_bytes, alice.public_bytes)
    seen_safety = keys_bob.safety_number  # bob vs mallory
    detected = seen_safety != real_safety
    return {
        "attack": "impersonate",
        "detected_by": "safety_number",
        "detected": detected,
        "expected_safety_with_alice": real_safety,
        "observed_safety_number": seen_safety,
    }


def run() -> dict:
    a = attack_a_swap_ephemeral()
    b = attack_b_impersonate()
    return {"results": [a, b], "all_detected": a["detected"] and b["detected"]}


def main() -> int:
    report = run()
    print("=== offensive: active man-in-the-middle on the handshake ===\n")
    for r in report["results"]:
        status = "DETECTED" if r["detected"] else "MISSED"
        print(f"[{status}] attack={r['attack']} caught_by={r['detected_by']}")
        if r["attack"] == "impersonate":
            print(f"          safety number Bob sees  : {r['observed_safety_number']}")
            print(f"          safety number for Alice  : {r['expected_safety_with_alice']}")
            print("          -> they differ, so the humans catch the impersonation.")
    if report["all_detected"]:
        print("\nRESULT: PASS - both the signature check and the safety number "
              "stop the MITM.")
        return 0
    print("\nRESULT: FAIL - an attack went undetected.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
