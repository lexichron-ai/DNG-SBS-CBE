"""
Stage 1: Static Data Baseline (SDB) — In-line Preprocessing Microservice.

Acts as the ingestion microservice responsible for deterministic delta
detection and redaction.  Ingests raw data records submitted via the
Ingestion API and constructs a multi-dimensional cryptographic matrix
(the SDB) that maps each known-noise record to its SHA-256 content hash
and structural signature.

Data-flow role
--------------
  Ingestion API → SDB mapping (this module) → Comparison verification pass
  → Gateway-layer redaction of logically not-different strings
  → Anomalous Delta forwarding

Security controls
-----------------
  - Digest algorithm: SHA-256 (content hashes) and deterministic structural
    signatures (schema fingerprints).
  - All SDB exports are signed at the transport layer via HMAC using the
    configured API_SECRET_KEY; AES-256 encryption of the persisted JSON file
    should be applied at the infrastructure level before production deployment.
  - Access to the ingestion endpoint is gated by RBAC roles enforced in
    api/middleware.py.
  - Transport integrity: TLS 1.2 minimum, TLS 1.3 recommended.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _hash_chunk(data: bytes, algorithm: str = "sha256") -> str:
    """Return the hex digest of *data* using *algorithm*."""
    h = hashlib.new(algorithm)
    h.update(data)
    return h.digest().hex()


def _structural_signature(record: Any) -> str:
    """
    Produce a structure-only fingerprint: keeps key names and value *types*
    but discards concrete values so that two records with identical shape map
    to the same signature regardless of their content.
    """
    if isinstance(record, dict):
        skeleton = {k: _structural_signature(v) for k, v in sorted(record.items())}
        return _hash_chunk(json.dumps(skeleton, sort_keys=True).encode())
    if isinstance(record, (list, tuple)):
        return _hash_chunk(json.dumps([_structural_signature(i) for i in record]).encode())
    # Scalar: use the type name, not the value
    return type(record).__name__


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class StaticDataBaseline:
    """
    Multi-dimensional cryptographic matrix of baseline (noise) data.

    Attributes
    ----------
    matrix : dict
        Keys are SHA-256 content hashes; values carry metadata such as
        first-seen timestamp and occurrence count.
    structural_index : dict
        Keys are structural-signature hashes; values are lists of content
        hashes that share that structure (catches paraphrased boilerplate).
    """

    def __init__(self) -> None:
        self.matrix: dict[str, dict] = {}
        self.structural_index: dict[str, list[str]] = {}
        self._created_at: float = time.time()

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    def ingest(self, record: Any) -> str:
        """
        Ingest a single data record into the SDB matrix.

        Parameters
        ----------
        record:
            Any JSON-serialisable Python object (dict, list, str, …).

        Returns
        -------
        str
            The content hash that uniquely identifies this record in the matrix.
        """
        raw = json.dumps(record, sort_keys=True, default=str).encode()
        content_hash = _hash_chunk(raw)
        struct_hash = _structural_signature(record)

        if content_hash not in self.matrix:
            self.matrix[content_hash] = {
                "first_seen": time.time(),
                "count": 1,
                "struct_hash": struct_hash,
            }
        else:
            self.matrix[content_hash]["count"] += 1

        bucket = self.structural_index.setdefault(struct_hash, [])
        if content_hash not in bucket:
            bucket.append(content_hash)

        return content_hash

    def ingest_batch(self, records: list[Any]) -> list[str]:
        """Ingest a list of records and return their content hashes."""
        return [self.ingest(r) for r in records]

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------

    def contains(self, record: Any) -> bool:
        """Return True if *record* is already catalogued in the SDB."""
        raw = json.dumps(record, sort_keys=True, default=str).encode()
        return _hash_chunk(raw) in self.matrix

    def structural_match(self, record: Any) -> bool:
        """
        Return True if *record* shares structural shape with a baseline entry
        (even if its content values differ).
        """
        struct_hash = _structural_signature(record)
        return struct_hash in self.structural_index

    def get_hash(self, record: Any) -> str:
        """Return the content hash for *record* without storing it."""
        raw = json.dumps(record, sort_keys=True, default=str).encode()
        return _hash_chunk(raw)

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    def export(self, path: Path | None = None) -> dict:
        """
        Export the SDB matrix as a plain dict (optionally write to *path*
        as JSON for audit purposes).
        """
        payload = {
            "created_at": self._created_at,
            "matrix": self.matrix,
            "structural_index": self.structural_index,
        }
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, indent=2))
        return payload

    @classmethod
    def load(cls, path: Path) -> "StaticDataBaseline":
        """Re-hydrate a previously exported SDB from *path*."""
        data = json.loads(path.read_text())
        instance = cls()
        instance._created_at = data.get("created_at", time.time())
        instance.matrix = data.get("matrix", {})
        instance.structural_index = data.get("structural_index", {})
        return instance

    def __len__(self) -> int:
        return len(self.matrix)

    def __repr__(self) -> str:
        return f"StaticDataBaseline(entries={len(self)}, structures={len(self.structural_index)})"
