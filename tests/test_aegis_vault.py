"""Functional tests for aegis_vault.py — run from the repository root:

    python3 tests/test_aegis_vault.py

Covers the behaviors claimed in README.md, including the documented
known limitation: a full history rewrite with recomputed hashes is
NOT detected by verify_chain() in v0.1.0 (no signatures, no external
anchor). That test asserts the limitation exists so it cannot be
forgotten; when signing and anchoring land, it should be inverted.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aegis_vault import AegisVault, SecurityError

SECRET = 12345678901234567890


def main():
    v = AegisVault(threshold=3, total_shares=5)
    shares = v.initialize(SECRET)
    print("1. initialize: 5 shares issued, chain blocks:", len(v.chain))

    rec = v.verify_and_reconstruct([shares[0], shares[2], shares[4]])
    print("2. reconstruct with 3 shares matches secret:", rec == SECRET)
    assert rec == SECRET

    try:
        v.verify_and_reconstruct([shares[0], shares[1]])
        print("3. FAIL: 2 shares reconstructed")
        sys.exit(1)
    except ValueError:
        print("3. reconstruct with 2 shares correctly refused")

    new_shares = v.proactive_refresh(shares)
    print("4. refresh issued, epoch advanced, chain blocks:", len(v.chain))

    try:
        v.verify_and_reconstruct([shares[0], shares[1], shares[2]])
        print("5. FAIL: old-epoch shares still accepted after refresh")
        sys.exit(1)
    except SecurityError:
        print("5. old-epoch shares correctly rejected after refresh")

    rec2 = v.verify_and_reconstruct([new_shares[1], new_shares[3], new_shares[4]])
    print("6. refreshed shares reconstruct the SAME root secret:", rec2 == SECRET)
    assert rec2 == SECRET

    print("7. verify_chain on intact chain:", v.verify_chain())
    assert v.verify_chain()

    v.chain[0]["metadata"]["threshold"] = 2
    print("8. verify_chain after in-place metadata edit:", v.verify_chain(),
          "(False = tamper detected)")
    assert not v.verify_chain()

    # Known limitation (README, limitation 1): rewrite + recompute passes.
    v2 = AegisVault(threshold=3, total_shares=5)
    v2.initialize(999)
    v2.chain[0]["metadata"]["total_shares"] = 99
    for i, b in enumerate(v2.chain):
        b["prev_hash"] = v2.chain[i - 1]["block_hash"] if i else "0" * 64
        body = {k: val for k, val in b.items() if k != "block_hash"}
        b["block_hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()).hexdigest()
    print("9. verify_chain after full rewrite + recomputed hashes:",
          v2.verify_chain(), "(True = rewrite invisible; known limitation)")
    assert v2.verify_chain()  # documents the limitation; invert when fixed

    print("All checks behaved as documented.")


if __name__ == "__main__":
    main()
