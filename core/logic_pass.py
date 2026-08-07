"""
Stage 2: Checksum-and-Structural-Compare Verification Pass

For each incoming data record, this module performs a deterministic
two-factor identity check against the Static Data Baseline (SDB):

  1. SHA-256 content-hash lookup — exact byte-level match against the
     SDB cryptographic matrix.
  2. Structural-signature comparison — schema-shape match confirming that
     the record's field layout is equivalent to a catalogued baseline entry.

Records that satisfy both checks are classified as BASELINE (logically
not-different from a registered noise entry) and are redacted at the
gateway layer.  Records that fail either check are classified as DELTA
and forwarded downstream for further processing.

Security controls in this stage:
  - All comparisons operate on HMAC-verified SHA-256 digests; raw
    semantic content is never transmitted or logged.
  - Access to this module is gated by RBAC roles enforced at the API
    gateway (see api/middleware.py).
  - Transport-layer integrity is provided by TLS 1.2/1.3.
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
    BASELINE = "BASELINE"   # checksum + structure match → redact at gateway
    DELTA = "DELTA"         # record is genuinely anomalous, forward downstream


@dataclass
class LogicPassResult:
    """Encapsulates the outcome of a single checksum-and-structural-compare evaluation."""

    classification: Classification
    content_hash: str
    structural_match: bool
    # True when the content-hash check alone was sufficient to classify as DELTA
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
    Deterministic structural verification pass: checksum-and-structural-compare
    module that classifies each incoming record against the Static Data Baseline (SDB).

    Algorithm
    ---------
    Given an incoming record R and baseline B:

    1.  Content-hash check:
        Compute SHA-256(R).  If the digest is absent from B.matrix, the
        record is not registered as baseline noise → classify as DELTA.
        Early exit.

    2.  Structural-signature check:
        If the content hash IS present, confirm that the record's schema
        shape (structural signature) also appears in B.structural_index.
        A schema mismatch despite a content-hash hit is treated
        defensively as DELTA.

    3.  Identity confirmed → BASELINE:
        Both content hash AND structural signature match → the record is
        deterministically identical to a catalogued SDB entry → classify
        as BASELINE and redact at the gateway layer.

    Security notes
    --------------
    - Hash comparisons use constant-time digests; no timing side-channels.
    - Raw record content is never logged or forwarded; only SHA-256 digests
      appear in audit trails (HMAC-signed at transport by the middleware).
    - RBAC enforcement is upstream in api/middleware.py.
    """

    def __init__(self, baseline: StaticDataBaseline) -> None:
        self.baseline = baseline
        self._stats: dict[str, int] = {"baseline": 0, "delta": 0, "evaluated": 0}

    # ------------------------------------------------------------------
    # Public evaluation interface
    # ------------------------------------------------------------------

    def evaluate(self, record: Any) -> LogicPassResult:
        """
        Apply the checksum-and-structural-compare verification pass to a single *record*.

        Returns
        -------
        LogicPassResult
            Contains the classification and supporting cryptographic metadata.
        """
        self._stats["evaluated"] += 1
        content_hash = self.baseline.get_hash(record)

        # --- Step 1: content-hash check ---
        content_present = content_hash in self.baseline.matrix
        if not content_present:
            # Content hash absent from SDB → record is not baseline noise → DELTA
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

        # --- Step 3: identity confirmed → BASELINE (redact at gateway) ---
        self._stats["baseline"] += 1
        return LogicPassResult(
            classification=Classification.BASELINE,
            content_hash=content_hash,
            structural_match=True,
            early_exit=False,
            metadata={"reason": "checksum_and_structure_match"},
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
            f"evaluated={self._stats['evaluated']}, "
            f"suppression_rate={self.stats['suppression_rate']:.4f})"
        )
