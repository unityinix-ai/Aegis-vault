# Aegis Vault — Threat Model

**Version:** 0.1
**Date:** 28 November 2026
**Author:** Alexander Leonard / Wonderbrothers
**Applies to:** the v0.1.0 reference implementation in this repository

## Primary Threat Actors

1. **Autonomous Agent Swarms**
   Machine-speed adversaries reported to be capable of reconnaissance, privilege escalation, data theft, and encryption in minutes. Human response times are insufficient; controls must be deterministic and pre-committed rather than advisory.

2. **Cryptanalytic Pressure on Classical Public-Key Cryptography**
   Unverified but widely discussed reports in November 2026 claim AI-assisted progress against integer factorization and related problems. These reports are not peer-reviewed or confirmed. This design does not depend on them: the threshold split's confidentiality is information-theoretic and does not rest on factoring or discrete-logarithm assumptions. What would fall with RSA/ECC is a future signature layer, which is why the planned schemes are hash- and lattice-based.

3. **Compromised Individual Agents**
   Any single agent host, container, or enclave may be fully controlled by an adversary. The system must remain secure under this condition: no single guardian's share reconstructs anything.

4. **Prompt Injection / Context Poisoning**
   LLM-based policy layers can be subverted through their inputs. Authorization decisions that matter must be made by deterministic, non-LLM checks and cryptographic verification, not by a model's judgment.

## Assets Protected

- Root secrets and high-privilege signing keys
- State transition authorization
- Audit trail integrity
- The ability to reconstruct secrets only under threshold conditions

## Security Goals

- No single compromised agent can reconstruct the root secret or authorize high-risk actions.
- Stolen shares from previous epochs become useless after a proactive refresh.
- In-place modification of the state ledger is detectable by any holder of the chain.
- Reconstruction events are recorded in the same chain they draw from.

## Known Limitations (v0.1.0) — goals not yet met

These are stated so no reader mistakes the goals above for current guarantees:

- **Wholesale chain replacement is not detectable.** Blocks are unsigned and the chain head is not externally anchored; an attacker who can replace the entire chain and recompute its hashes produces a chain that verifies. Fix (planned): sign every block (ML-DSA, with SLH-DSA as a hash-based backup) and anchor the chain head outside the writer's control.
- **Share commitments are not hiding.** A commitment is a plain SHA-256 hash of the share; anyone holding the ledger can confirm a candidate share offline. Fix (planned): randomized or Feldman/Pedersen-style commitments.
- **The dealer retains the root secret in memory** in the reference implementation. Deployments must treat the dealer's process as a trust boundary.
- **Refresh is centralized in the reference implementation** (all shares present in one place). Fix (planned): per-guardian refresh, where each guardian rotates its own share from an exchanged zero-constant polynomial.

## Non-Goals (Current Version)

- Full production hardening and formal verification
- Side-channel resistance of the Python reference implementation
- Network-level transport security (to be layered separately, e.g. hybrid ML-KEM key exchange)
- Protection against physical extraction from hardware security modules

## Assumptions

- At least k of the n share guardians remain uncompromised at any given time.
- The hash function used for chaining and commitments (SHA-256) remains preimage- and collision-resistant for the lifetime of the system.
- Guardians can securely exchange refresh material when performing a proactive refresh.

## Future Mitigations

- ML-DSA (FIPS 204) signing of every ledger block; SLH-DSA (FIPS 205) as a hash-based backup signature scheme
- External anchoring of the chain head
- Hiding share commitments
- Per-guardian proactive refresh
- Encrypted share distribution via ML-KEM (FIPS 203)
- Isolation of the ledger write path from agent execution environments
- Formal verification of the threshold and chaining logic
