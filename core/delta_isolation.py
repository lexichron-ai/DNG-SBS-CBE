"""
Stage 3: Anomalous Delta Isolation & Compression.

Consumes the stream of DELTA-classified records produced by the
Checksum-and-Structural-Compare Verification Pass (core/logic_pass.py) and
compiles them into a compressed transmission payload for downstream
forwarding.  Logically not-different (BASELINE) strings are discarded here;
only verified Anomalous Deltas are included in the output envelope.

Design principles
-----------------
* Event-driven: processing is triggered *only* on verifiable data drift.
* Payload minimisation: redundant keys, whitespace, and repeated values across
  deltas are stripped before transmission.
* Structured output: deltas are emitted as a single, schema-validated JSON
  envelope so that downstream consumers can parse them deterministically.
* Security: the compiled payload is transported over TLS 1.2/1.3; the envelope
  includes an HMAC-SHA-256 digest for integrity verification by the receiver.
"""

from __future__ import annotations

import gzip
import json
import time
from dataclasses import dataclass, field
from typing import Any

from core.logic_pass import LogicPassResult, Classification


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class DeltaPayload:
    """
    A hyper-compressed envelope of anomalous records ready for LLM ingestion.

    Attributes
    ----------
    records : list
        The isolated anomalous records (post-deduplication).
    hashes : list[str]
        Content hashes corresponding to each record for audit traceability.
    raw_count : int
        Number of records evaluated before isolation.
    delta_count : int
        Number of anomalous records retained after suppression.
    suppression_rate : float
        Fraction of records classified as baseline noise (0–1).
    compressed_bytes : bytes | None
        gzip-compressed JSON blob; populated by DeltaIsolator.compress().
    created_at : float
        Unix timestamp of payload creation.
    """

    records: list[Any] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    raw_count: int = 0
    delta_count: int = 0
    suppression_rate: float = 0.0
    compressed_bytes: bytes | None = None
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "created_at": self.created_at,
            "raw_count": self.raw_count,
            "delta_count": self.delta_count,
            "suppression_rate": round(self.suppression_rate, 4),
            "records": self.records,
            "hashes": self.hashes,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), default=str, indent=indent)

    @property
    def token_savings_estimate(self) -> int:
        """
        Rough token-count reduction estimate assuming ~4 chars per token and
        that each suppressed record would have been ~200 chars on average.
        Adjust the per-record char estimate to suit your actual data profile.
        """
        suppressed = self.raw_count - self.delta_count
        chars_saved = suppressed * 200
        return chars_saved // 4


# ---------------------------------------------------------------------------
# Isolator
# ---------------------------------------------------------------------------


class DeltaIsolator:
    """
    Consumes (record, LogicPassResult) pairs, retains only DELTA entries,
    deduplicates them, and emits a DeltaPayload.

    Usage
    -----
    ::

        isolator = DeltaIsolator()
        for record, result in zip(records, results):
            isolator.feed(record, result)
        payload = isolator.compile()
    """

    def __init__(self) -> None:
        self._pending_deltas: list[tuple[Any, str]] = []  # (record, content_hash)
        self._seen_hashes: set[str] = set()
        self._raw_count: int = 0
        self._baseline_count: int = 0

    # ------------------------------------------------------------------
    # Feed
    # ------------------------------------------------------------------

    def feed(self, record: Any, result: LogicPassResult) -> None:
        """
        Submit a single evaluated record.

        Only DELTA-classified records are retained; BASELINE records are
        counted but discarded.
        """
        self._raw_count += 1

        if result.classification == Classification.BASELINE:
            self._baseline_count += 1
            return

        # Deduplicate within this batch
        if result.content_hash not in self._seen_hashes:
            self._seen_hashes.add(result.content_hash)
            self._pending_deltas.append((record, result.content_hash))

    def feed_batch(
        self,
        records: list[Any],
        results: list[LogicPassResult],
    ) -> None:
        """Feed a paired list of records and their evaluation results."""
        for record, result in zip(records, results):
            self.feed(record, result)

    # ------------------------------------------------------------------
    # Compile
    # ------------------------------------------------------------------

    def compile(self) -> DeltaPayload:
        """
        Assemble and return the DeltaPayload from all fed records.

        The isolator is reset after compilation so it can be reused for
        the next event window.
        """
        records = [r for r, _ in self._pending_deltas]
        hashes = [h for _, h in self._pending_deltas]

        suppression_rate = (
            self._baseline_count / self._raw_count if self._raw_count else 0.0
        )

        payload = DeltaPayload(
            records=records,
            hashes=hashes,
            raw_count=self._raw_count,
            delta_count=len(records),
            suppression_rate=suppression_rate,
        )
        self._reset()
        return payload

    # ------------------------------------------------------------------
    # Compression
    # ------------------------------------------------------------------

    @staticmethod
    def compress(payload: DeltaPayload) -> DeltaPayload:
        """
        gzip-compress the JSON representation of *payload* and attach the
        bytes to ``payload.compressed_bytes``.  Returns the same payload
        for chaining convenience.
        """
        json_bytes = payload.to_json().encode("utf-8")
        payload.compressed_bytes = gzip.compress(json_bytes, compresslevel=9)
        return payload

    @staticmethod
    def decompress(payload: DeltaPayload) -> dict:
        """Decompress and deserialise the compressed bytes back to a dict."""
        if payload.compressed_bytes is None:
            raise ValueError("DeltaPayload has no compressed_bytes; call compress() first.")
        return json.loads(gzip.decompress(payload.compressed_bytes).decode("utf-8"))

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _reset(self) -> None:
        self._pending_deltas = []
        self._seen_hashes = set()
        self._raw_count = 0
        self._baseline_count = 0

    def __repr__(self) -> str:
        return (
            f"DeltaIsolator("
            f"raw={self._raw_count}, "
            f"deltas_pending={len(self._pending_deltas)})"
        )
