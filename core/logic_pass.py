"""
Stage 2: Double-Negative Logic Pass — ¬(¬P) ≡ P

For each incoming data record, this module determines whether it is
"not-not-the-baseline", i.e. provably equivalent to an already-catalogued
noise entry.  If the identity holds, the record is classified as BASELINE and
should be dropped at the gateway without semantic parsing overhead.

Boolean theorem applied:
    P  = "record is baseline noise"
    ¬P = "record is NOT baseline noise"   (first negation)
    ¬(¬P) = "record is NOT (not baseline)" = P  (double negation → identity)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from core.baseline import StaticDataBaseline


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


class Classification(str, Enum):
    BASELINE = "BASELINE"   # ¬(¬P) ≡ P  →  noise, drop at gateway
    DELTA = "DELTA"         # record is genuinely anomalous, forward downstream


@dataclass
class LogicPassResult:
    """Encapsulates the outcome of a single double-negative evaluation."""

    classification: Classification
    content_hash: str
    structural_match: bool
    # True when the first negation alone was sufficient to classify as DELTA
    early_exit: bool = False
    metadata: dict = field(default_factory=dict)

    @property
    def is_baseline(self) -> bool:
        return self.classification == Classification.BASELINE

    @property
    def is_delta(self) -> bool:
        return self.classification == Classification.DELTA


# ---------------------------------------------------------------------------
# Core logic
# ---------------------------------------------------------------------------


class DoubleNegativeLogicPass:
    """
    Implements the ¬(¬P) ≡ P identity check against a StaticDataBaseline.

    Algorithm
    ---------
    Given an incoming record R and baseline B:

    1.  First negation  — ¬P:
        Compute content_hash(R).  If hash NOT IN B.matrix → R is "not
        baseline" (¬P is True).  Because ¬(¬P) would then be False ≠ P, we
        immediately know R is a DELTA.  Early exit.

    2.  Structural negation check:
        If content_hash IS in B.matrix, confirm structural_match too.
        Structural match alone (without content match) is insufficient; we
        emit DELTA with a "structural_only" flag for downstream review.

    3.  Double-negative confirmation — ¬(¬P) ≡ P:
        Both content hash AND structural signature match → the record is
        provably identical to a baseline entry → classify as BASELINE.
        Safe to drop without semantic parsing.
    """

    def __init__(self, baseline: StaticDataBaseline) -> None:
        self.baseline = baseline
        self._stats: dict[str, int] = {"baseline": 0, "delta": 0, "evaluated": 0}

    # ------------------------------------------------------------------
    # Public evaluation interface
    # ------------------------------------------------------------------

    def evaluate(self, record: Any) -> LogicPassResult:
        """
        Apply the double-negative logic pass to a single *record*.

        Returns
        -------
        LogicPassResult
            Contains the classification and supporting cryptographic metadata.
        """
        self._stats["evaluated"] += 1
        content_hash = self.baseline.get_hash(record)

        # --- Step 1: first negation ---
        content_present = content_hash in self.baseline.matrix
        if not content_present:
            # ¬P is True → ¬(¬P) is False → record is NOT baseline → DELTA
            self._stats["delta"] += 1
            return LogicPassResult(
                classification=Classification.DELTA,
                content_hash=content_hash,
                structural_match=self.baseline.structural_match(record),
                early_exit=True,
                metadata={"reason": "content_hash_not_in_baseline"},
            )

        # --- Step 2: structural confirmation ---
        struct_match = self.baseline.structural_match(record)
        if not struct_match:
            # Structural mismatch despite content hash collision (extremely
            # unlikely with SHA-256, but handled defensively).
            self._stats["delta"] += 1
            return LogicPassResult(
                classification=Classification.DELTA,
                content_hash=content_hash,
                structural_match=False,
                early_exit=False,
                metadata={"reason": "structural_mismatch"},
            )

        # --- Step 3: double-negative identity confirmed → BASELINE ---
        self._stats["baseline"] += 1
        return LogicPassResult(
            classification=Classification.BASELINE,
            content_hash=content_hash,
            structural_match=True,
            early_exit=False,
            metadata={"reason": "double_negative_identity_confirmed"},
        )

    def evaluate_batch(self, records: list[Any]) -> list[LogicPassResult]:
        """Evaluate a batch of records and return one result per record."""
        return [self.evaluate(r) for r in records]

    def filter_deltas(self, records: list[Any]) -> list[Any]:
        """Return only the records that are classified as DELTA."""
        return [r for r, result in zip(records, self.evaluate_batch(records)) if result.is_delta]

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    @property
    def stats(self) -> dict[str, int | float]:
        """Running totals and baseline-suppression rate."""
        total = self._stats["evaluated"]
        rate = (self._stats["baseline"] / total) if total else 0.0
        return {**self._stats, "suppression_rate": round(rate, 4)}

    def reset_stats(self) -> None:
        self._stats = {"baseline": 0, "delta": 0, "evaluated": 0}

    def __repr__(self) -> str:
        return (
            f"DoubleNegativeLogicPass("
            f"baseline_entries={len(self.baseline)}, "
            f"evaluated={self._stats['evaluated']})"
        )
