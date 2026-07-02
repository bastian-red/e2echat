"""Offensive demos as regression tests: MITM caught, eavesdrop leaks no plaintext."""

import asyncio

from offensive import eavesdrop, mitm


def test_mitm_both_attacks_detected():
    report = mitm.run()
    assert report["all_detected"]
    for r in report["results"]:
        assert r["detected"], r


def test_mitm_impersonation_safety_numbers_diverge():
    r = mitm.attack_b_impersonate()
    assert r["observed_safety_number"] != r["expected_safety_with_alice"]


def test_eavesdrop_leaks_no_plaintext_but_shows_metadata():
    result = asyncio.run(eavesdrop._run())
    verdict = eavesdrop.analyze(result)
    assert verdict["plaintext_leaked"] == []
    md = verdict["metadata_visible"]
    assert md["msg_frames"] >= 2          # ciphertext frames were routed
    assert "alice" in md["names"]         # but metadata is exposed
    assert "lab" in md["rooms"]
