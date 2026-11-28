# Aegis Vault

**Threshold-controlled, hash-chained secret sharing for multi-agent systems — a reference implementation.**

Aegis Vault splits a root secret across n guardians using Shamir's Secret Sharing, so any k of them can reconstruct it and fewer than k learn nothing. Every issuance, refresh, and reconstruction is recorded in an append-only, hash-chained log with per-share commitments, so the vault's history can be re-verified by anyone holding the chain.

Developed by Alexander Damian Leonard, dba Wonderbrothers (brand: Unityinix). Aegis Vault is one component of the Aegis body of work on verifiable state integrity for autonomous systems.

## Why this design

Two properties motivated it:

- **The split does not depend on factoring or discrete logarithms.** Shamir's scheme is polynomial interpolation over a finite field; its confidentiality is information-theoretic. A breakthrough against RSA or elliptic-curve cryptography — classical or quantum — does not by itself recover a secret from fewer than k shares.
- **The record is the product.** Agent systems act faster than operators can watch. A vault whose every state change is hash-chained and commitment-checked gives a reviewer something stronger than a log file: a history in which in-place tampering is detectable and which can be re-derived independently.

Reports circulating in November 2026 — of autonomous agent swarms breaching networks in minutes, and unverified claims of AI-assisted pressure on classical public-key mathematics — describe the environment this design assumes. They are motivation, not established fact, and nothing in this repository depends on them being true.

## What it does

- **Threshold split (k-of-n)** over the secp256k1 field prime. Shares are issued with SHA-256 commitments recorded in the genesis block of the chain.
- **Commitment-checked reconstruction.** Submitted shares are verified against the current epoch's recorded commitments before Lagrange reconstruction; stale or altered shares are rejected.
- **Proactive refresh.** A zero-constant-term polynomial rotation moves all shares to a new epoch while the root secret stays the same; prior-epoch shares no longer verify.
- **Hash-chained log.** Each event (genesis, refresh, reconstruction) appends a block linked to the previous block's hash. `verify_chain()` re-derives the entire chain.

## Verified behavior

The reference implementation was functionally tested on 2026-11-28. The tests are in `tests/` and can be run with `python3 tests/test_aegis_vault.py`:

- Split, then reconstruct with exactly k shares, returns the original secret.
- Reconstruction with k−1 shares is refused.
- After a refresh, prior-epoch shares are rejected, and refreshed shares reconstruct the same root secret.
- An in-place edit to a recorded block is detected by chain verification.
- **A full history rewrite with recomputed hashes is NOT detected.** See the limitations below. This is stated here, not buried.

## Status and limitations — read before use

This is a research reference implementation (v0.1.0, alpha). It is not production-hardened, not independently audited, and not certified for any regulated use. Known limitations, each with its planned fix:

1. **No block signatures, no external anchor.** Blocks carry a signature placeholder only. Until every block is signed (ML-DSA / SLH-DSA are the planned schemes) and the chain head is anchored outside the writer, a complete rewrite of the chain with recomputed hashes passes verification. The log is tamper-evident against in-place edits, not yet against wholesale replacement.
2. **Commitments are plain hashes of the shares.** A recorded commitment lets anyone confirm a candidate share offline. Hiding commitments (randomized, or Feldman/Pedersen-style) are the planned upgrade.
3. **The dealer object retains the root secret in memory** after initialization. The threshold guarantee governs reconstruction from shares, not the dealer's own process memory.
4. **Refresh requires all n shares in one place.** Production proactive secret sharing refreshes each share at its own guardian; this reference implementation centralizes the step for clarity.

## Quick start

```python
from aegis_vault import AegisVault

vault = AegisVault(threshold=3, total_shares=5)  # example parameters, not a deployment prescription
shares = vault.initialize(123456789)  # stand-in integer secret within the field

new_shares = vault.proactive_refresh(shares)  # root secret unchanged, old shares invalidated
recovered = vault.verify_and_reconstruct([new_shares[0], new_shares[2], new_shares[4]])
assert vault.verify_chain()
```

## License

The core library is released under the **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)**. The full text is in `LICENSE`; the dual-license terms are summarized in `LICENSE_NOTES.md`.

**Commercial dual licensing** is available from Wonderbrothers for organizations that require closed-source deployment or networked services without AGPL obligations. Contact: Unityinix@gmail.com.

## Attribution

Alexander Damian Leonard, dba Wonderbrothers. Aegis Vault is part of a broader effort to maintain deterministic, verifiable control over autonomous systems under machine-speed threat conditions — with the limits of the current implementation stated in the open, in this file.
