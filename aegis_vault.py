"""
Aegis Vault — Deterministic, threshold-controlled, hash-chained runtime integrity.

Proactive share refresh keeps the root secret constant while invalidating
stolen shares from previous epochs. Designed for multi-agent systems under
machine-speed and cryptographic pressure.

License: AGPL-3.0 (commercial dual-license available)
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Dict, List, Optional, Tuple


# secp256k1 field prime — information-theoretically suitable for SSS at this size
PRIME = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def mod_inverse(k: int, p: int = PRIME) -> int:
    return pow(k, p - 2, p)


class SecurityError(Exception):
    """Raised when share integrity or chain verification fails."""


class AegisVault:
    def __init__(self, threshold: int, total_shares: int):
        if not (1 < threshold <= total_shares):
            raise ValueError("Threshold k must satisfy 1 < k <= n")
        self.k = threshold
        self.n = total_shares
        self.chain: List[Dict] = []
        self.root_secret: Optional[int] = None

    def _eval_poly(self, coeffs: List[int], x: int) -> int:
        result = 0
        for coeff in reversed(coeffs):
            result = (result * x + coeff) % PRIME
        return result

    def _commit_share(self, epoch: int, x: int, y: int) -> str:
        return sha256_hex(f"epoch:{epoch}|x:{x}|y:{y}".encode())

    def _append_block(
        self,
        event: str,
        epoch: int,
        commitments: List[str],
        metadata: Dict,
        signature: Optional[str] = None,
    ) -> Dict:
        prev_hash = self.chain[-1]["block_hash"] if self.chain else "0" * 64
        block = {
            "index": len(self.chain),
            "epoch": epoch,
            "event": event,
            "prev_hash": prev_hash,
            "commitments": commitments,
            "metadata": metadata,
            "signature": signature,  # placeholder for ML-DSA / SLH-DSA
        }
        body = {k: v for k, v in block.items() if k != "block_hash"}
        serialized = json.dumps(body, sort_keys=True).encode()
        block["block_hash"] = sha256_hex(serialized)
        self.chain.append(block)
        return block

    def initialize(self, secret: int) -> List[Tuple[int, int]]:
        """
        Genesis split. The root secret remains constant across all future
        proactive refreshes.
        """
        if not (0 <= secret < PRIME):
            raise ValueError("Secret must be an integer within the finite field")
        self.root_secret = secret
        coeffs = [secret] + [secrets.randbelow(PRIME) for _ in range(self.k - 1)]
        shares = [(x, self._eval_poly(coeffs, x)) for x in range(1, self.n + 1)]
        commitments = [self._commit_share(0, x, y) for x, y in shares]
        self._append_block(
            "GENESIS",
            0,
            commitments,
            {"threshold": self.k, "total_shares": self.n},
        )
        return shares

    def proactive_refresh(
        self, current_shares: List[Tuple[int, int]]
    ) -> List[Tuple[int, int]]:
        """
        Zero-sum (zero-constant) polynomial refresh.
        Root secret is unchanged. All previous-epoch shares become invalid.
        """
        if len(current_shares) != self.n:
            raise ValueError("All current shares must be supplied for coordinated refresh")

        latest = self.chain[-1]
        next_epoch = latest["epoch"] + 1

        # Constant term is zero → secret remains identical
        refresh_coeffs = [0] + [secrets.randbelow(PRIME) for _ in range(self.k - 1)]

        new_shares = []
        for x, y in current_shares:
            delta = self._eval_poly(refresh_coeffs, x)
            new_y = (y + delta) % PRIME
            new_shares.append((x, new_y))

        commitments = [self._commit_share(next_epoch, x, y) for x, y in new_shares]
        self._append_block(
            "PROACTIVE_REFRESH",
            next_epoch,
            commitments,
            {"derived_from": latest["block_hash"]},
        )
        return new_shares

    def verify_and_reconstruct(
        self, provided: List[Tuple[int, int]]
    ) -> int:
        """
        Verify each share against the immutable commitments recorded in the
        latest block, then reconstruct via Lagrange interpolation.
        """
        if len(provided) < self.k:
            raise ValueError(f"Need at least {self.k} shares")

        latest = self.chain[-1]
        epoch = latest["epoch"]
        recorded = latest["commitments"]

        for x, y in provided:
            if not (1 <= x <= self.n):
                raise ValueError(f"Invalid share index {x}")
            expected = recorded[x - 1]
            actual = self._commit_share(epoch, x, y)
            if actual != expected:
                raise SecurityError(f"Share integrity failure for guardian {x}")

        # Lagrange interpolation at x = 0
        secret = 0
        subset = provided[: self.k]
        for i, (xi, yi) in enumerate(subset):
            num, den = 1, 1
            for j, (xj, _) in enumerate(subset):
                if i != j:
                    num = (num * (-xj)) % PRIME
                    den = (den * (xi - xj)) % PRIME
            coeff = (num * mod_inverse(den)) % PRIME
            secret = (secret + yi * coeff) % PRIME

        self._append_block(
            "RECONSTRUCT",
            epoch,
            recorded,
            {"guardians": [x for x, _ in subset]},
        )
        return secret

    def verify_chain(self) -> bool:
        """Validate the entire hash chain from genesis to tip."""
        for i, block in enumerate(self.chain):
            expected_prev = self.chain[i - 1]["block_hash"] if i > 0 else "0" * 64
            if block["prev_hash"] != expected_prev:
                return False
            check = {k: v for k, v in block.items() if k != "block_hash"}
            recomputed = sha256_hex(json.dumps(check, sort_keys=True).encode())
            if recomputed != block["block_hash"]:
                return False
        return True
