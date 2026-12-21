#!/usr/bin/env python3
"""Periodic eval: does e2echat's protocol still hold up, in numbers?

The slower "quality" lane, separate from the free gate tests. It measures five
properties against thresholds and exits non-zero if any fails, so it can run
before ship and nightly:

1. **Handshake agreement** - N random identity pairs run the signed X25519
   handshake; every pair must derive matching directional keys and a matching
   safety number. Threshold: 100%.
2. **MITM detection** - N handshakes attacked two ways (forged signature and
   swapped ephemeral) must all be rejected, and impersonation must always shift
   the safety number. Threshold: 100%.
3. **AEAD fuzz** - many random plaintexts round-trip to identity, and every
   single-byte tamper on a sample is rejected. Threshold: 100%.
4. **Forward secrecy** - the session object retains no ephemeral private key, and
   two sessions between the same identities derive different keys (fresh
   ephemerals). This is what makes past traffic safe if an identity key leaks.
5. **Message latency** - mean encrypt+decrypt time over N messages, reported for
   the README and held under a generous ceiling.

    python evals/run_crypto.py [--pairs 200] [--fuzz 500] [--messages 2000]
                               [--max-latency-ms 5.0]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import aead, identity
from crypto.handshake import (
    HandshakeError,
    derive,
    ephemeral_public_bytes,
    generate_ephemeral,
    make_offer,
)
from crypto.session import InvalidTag, Session

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
ROOM = "lab"


def _fresh_pair():
    """Run one full handshake; return (session_a, session_b, keys_a, keys_b)."""
    a, b = identity.Identity.generate(), identity.Identity.generate()
    ea, eb = generate_ephemeral(), generate_ephemeral()
    oa, ob = make_offer(a, ea, ROOM), make_offer(b, eb, ROOM)
    ka = derive(a, ea, ROOM, ob["id_pub"], ob["eph_pub"], ob["sig"])
    kb = derive(b, eb, ROOM, oa["id_pub"], oa["eph_pub"], oa["sig"])
    sa = Session.from_handshake(ROOM, a.fingerprint, b.fingerprint, ka)
    sb = Session.from_handshake(ROOM, b.fingerprint, a.fingerprint, kb)
    return sa, sb, ka, kb


def eval_handshake_agreement(pairs: int) -> dict:
    ok = 0
    for _ in range(pairs):
        _, _, ka, kb = _fresh_pair()
        if (
            ka.send_key == kb.recv_key
            and ka.recv_key == kb.send_key
            and ka.send_key != ka.recv_key
            and ka.safety_number == kb.safety_number
        ):
            ok += 1
    return {
        "name": "handshake_agreement",
        "pairs": pairs,
        "agreed": ok,
        "agreement_rate": ok / pairs,
        "passed": ok == pairs,
    }


def eval_mitm_detection(trials: int) -> dict:
    forged_rejected = 0
    swapped_rejected = 0
    impersonation_shifted = 0
    for _ in range(trials):
        a, b = identity.Identity.generate(), identity.Identity.generate()
        ea, eb = generate_ephemeral(), generate_ephemeral()
        offer = make_offer(a, ea, ROOM)

        forged = dict(offer, sig=b"\x00" * 64)
        try:
            derive(b, eb, ROOM, forged["id_pub"], forged["eph_pub"], forged["sig"])
        except HandshakeError:
            forged_rejected += 1

        swapped = dict(offer, eph_pub=ephemeral_public_bytes(generate_ephemeral()))
        try:
            derive(b, eb, ROOM, swapped["id_pub"], swapped["eph_pub"], swapped["sig"])
        except HandshakeError:
            swapped_rejected += 1

        # Impersonation: Mallory self-signs; her safety number != the real one.
        mallory = identity.Identity.generate()
        me = generate_ephemeral()
        mo = make_offer(mallory, me, ROOM)
        kb = derive(b, eb, ROOM, mo["id_pub"], mo["eph_pub"], mo["sig"])
        real = identity.safety_number(b.public_bytes, a.public_bytes)
        if kb.safety_number != real:
            impersonation_shifted += 1

    total = trials * 3
    caught = forged_rejected + swapped_rejected + impersonation_shifted
    return {
        "name": "mitm_detection",
        "trials": trials,
        "forged_sig_rejected": forged_rejected,
        "swapped_ephemeral_rejected": swapped_rejected,
        "impersonation_safety_shifted": impersonation_shifted,
        "detection_rate": caught / total,
        "passed": caught == total,
    }


def eval_aead_fuzz(n: int) -> dict:
    key = os.urandom(aead.KEY_LEN)
    round_trips_ok = 0
    for i in range(n):
        pt = os.urandom(1 + (i % 200))
        aad = f"field/{i}".encode()
        if aead.decrypt(key, aead.encrypt(key, pt, aad), aad) == pt:
            round_trips_ok += 1

    tamper_checked = 0
    tamper_rejected = 0
    for _ in range(min(n, 50)):
        blob = bytearray(aead.encrypt(key, b"secret-payload", b"aad"))
        for j in range(len(blob)):
            m = bytearray(blob)
            m[j] ^= 0x01
            tamper_checked += 1
            try:
                aead.decrypt(key, bytes(m), b"aad")
            except InvalidTag:
                tamper_rejected += 1
    return {
        "name": "aead_fuzz",
        "round_trips": n,
        "round_trips_ok": round_trips_ok,
        "tamper_checked": tamper_checked,
        "tamper_rejected": tamper_rejected,
        "passed": round_trips_ok == n and tamper_rejected == tamper_checked,
    }


def eval_forward_secrecy(samples: int) -> dict:
    # The session must not retain any ephemeral private key material.
    sa, _, _, _ = _fresh_pair()
    slot_names = set(getattr(Session, "__slots__", ())) | set(vars(sa).keys())
    retains_ephemeral = any("eph" in name.lower() for name in slot_names)

    # Distinct sessions between the same identities must have distinct keys.
    a, b = identity.Identity.generate(), identity.Identity.generate()
    distinct = 0
    prev = set()
    for _ in range(samples):
        ea, eb = generate_ephemeral(), generate_ephemeral()
        ob = make_offer(b, eb, ROOM)
        ka = derive(a, ea, ROOM, ob["id_pub"], ob["eph_pub"], ob["sig"])
        if ka.send_key not in prev:
            distinct += 1
        prev.add(ka.send_key)
    return {
        "name": "forward_secrecy",
        "session_retains_ephemeral": retains_ephemeral,
        "samples": samples,
        "distinct_session_keys": distinct,
        "passed": (not retains_ephemeral) and distinct == samples,
    }


def eval_message_latency(messages: int, max_latency_ms: float) -> dict:
    sa, sb, _, _ = _fresh_pair()
    payload = b"a typical chat message of moderate length goes here."
    start = time.perf_counter()
    for _ in range(messages):
        seq, blob = sa.encrypt(payload)
        sb.decrypt(seq, blob)
    elapsed = time.perf_counter() - start
    mean_ms = (elapsed / messages) * 1000.0
    return {
        "name": "message_latency",
        "messages": messages,
        "mean_roundtrip_ms": mean_ms,
        "max_latency_ms": max_latency_ms,
        "throughput_msg_per_s": messages / elapsed if elapsed else float("inf"),
        "passed": mean_ms <= max_latency_ms,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="e2echat protocol security evals")
    p.add_argument("--pairs", type=int, default=200)
    p.add_argument("--mitm-trials", type=int, default=200)
    p.add_argument("--fuzz", type=int, default=500)
    p.add_argument("--fs-samples", type=int, default=200)
    p.add_argument("--messages", type=int, default=2000)
    p.add_argument("--max-latency-ms", type=float, default=5.0)
    args = p.parse_args(argv)

    results = [
        eval_handshake_agreement(args.pairs),
        eval_mitm_detection(args.mitm_trials),
        eval_aead_fuzz(args.fuzz),
        eval_forward_secrecy(args.fs_samples),
        eval_message_latency(args.messages, args.max_latency_ms),
    ]

    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_path = os.path.join(REPORTS_DIR, "protocol_eval.json")
    report = {
        "timestamp": time.time(),
        "results": results,
        "passed": all(r["passed"] for r in results),
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print("=== e2echat protocol evals ===")
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        print(f"[{status}] {r['name']}")
        for k, v in r.items():
            if k in ("name", "passed"):
                continue
            print(f"        {k}: {v}")
    print(f"\nreport: {report_path}")
    if report["passed"]:
        print("ALL EVALS PASSED")
        return 0
    print("SOME EVALS FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
