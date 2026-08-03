"""
IP Governance: OpenTimestamps anchoring to the Bitcoin blockchain.

This module automates:
1.  Stamping of CBE system specifications, logic-registry hashes, and
    manifest files onto the Bitcoin blockchain via OpenTimestamps.
2.  Verification of previously issued timestamps.
3.  Recording of every "Neutralised Noise" vs "Processed Delta" audit event
    into an append-only local manifest that is itself periodically anchored.

References: OpenTimestamps Python client — https://github.com/opentimestamps/python-opentimestamps
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("cbe.blockchain")

MANIFESTS_DIR = Path(__file__).parent / "manifests"

# ---------------------------------------------------------------------------
# Optional OTS import — fail gracefully so the rest of the CBE can operate
# without the blockchain dependency installed.
# ---------------------------------------------------------------------------
try:
    import opentimestamps.calendar  # noqa: F401
    from opentimestamps.core.timestamp import Timestamp
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.calendar import RemoteCalendar

    _OTS_AVAILABLE = True
except ImportError:  # pragma: no cover
    _OTS_AVAILABLE = False
    logger.warning(
        "opentimestamps library not installed. "
        "Blockchain anchoring will be simulated locally only."
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _load_manifest(path: Path) -> list[dict]:
    if path.exists():
        return json.loads(path.read_text())
    return []


def _save_manifest(path: Path, records: list[dict]) -> None:
    MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records, indent=2))


# ---------------------------------------------------------------------------
# AnchorResult
# ---------------------------------------------------------------------------


class AnchorResult:
    """
    Represents the result of a single timestamping operation.

    Attributes
    ----------
    file_hash : str
        SHA-256 hex digest of the anchored content.
    ots_file : Path | None
        Path to the persisted .ots proof file (None if OTS not available).
    timestamp : float
        Unix time when anchoring was requested.
    anchored : bool
        True if the OTS proof was successfully submitted to a calendar.
    simulated : bool
        True when the OTS library is absent and anchoring was only recorded
        locally.
    """

    def __init__(
        self,
        file_hash: str,
        ots_file: Path | None,
        anchored: bool,
        simulated: bool,
    ) -> None:
        self.file_hash = file_hash
        self.ots_file = ots_file
        self.timestamp = time.time()
        self.anchored = anchored
        self.simulated = simulated

    def to_dict(self) -> dict:
        return {
            "file_hash": self.file_hash,
            "ots_file": str(self.ots_file) if self.ots_file else None,
            "timestamp": self.timestamp,
            "anchored": self.anchored,
            "simulated": self.simulated,
        }

    def __repr__(self) -> str:
        mode = "simulated" if self.simulated else "anchored"
        return f"AnchorResult({mode}, hash={self.file_hash[:16]}...)"


# ---------------------------------------------------------------------------
# OpenTimestampsAnchor
# ---------------------------------------------------------------------------


class OpenTimestampsAnchor:
    """
    Automates Bitcoin-blockchain timestamping of CBE artefacts.

    Usage
    -----
    ::

        anchor = OpenTimestampsAnchor()
        result = anchor.stamp_file(Path("core/logic_pass.py"))
        anchor.record_audit_event("BASELINE", content_hash="abc123...")
    """

    # Public OTS calendar endpoints
    CALENDARS = [
        "https://alice.btc.calendar.opentimestamps.org",
        "https://bob.btc.calendar.opentimestamps.org",
        "https://finney.calendar.eternitywall.com",
    ]

    def __init__(self, manifest_name: str = "cbe_manifest.json") -> None:
        self._manifest_path = MANIFESTS_DIR / manifest_name
        self._records: list[dict] = _load_manifest(self._manifest_path)

    # ------------------------------------------------------------------
    # Stamping
    # ------------------------------------------------------------------

    def stamp_bytes(self, data: bytes, label: str = "") -> AnchorResult:
        """
        Compute SHA-256 of *data* and submit it to OTS calendars.

        Parameters
        ----------
        data : bytes
            Raw bytes to anchor (e.g. file contents, JSON spec).
        label : str
            Human-readable label stored in the local manifest.

        Returns
        -------
        AnchorResult
        """
        file_hash = hashlib.sha256(data).hexdigest()

        if not _OTS_AVAILABLE:
            result = AnchorResult(
                file_hash=file_hash,
                ots_file=None,
                anchored=False,
                simulated=True,
            )
            self._append_record(label, result)
            logger.info("Simulated anchor (OTS unavailable) | hash=%s", file_hash[:16])
            return result

        # Build OTS timestamp
        digest = _sha256(data)
        ts = Timestamp(digest)

        ots_path = MANIFESTS_DIR / f"{file_hash[:16]}.ots"
        anchored = False

        for calendar_url in self.CALENDARS:
            try:
                cal = RemoteCalendar(calendar_url)
                cal.submit(ts)
                anchored = True
                logger.info("Anchored to %s | hash=%s", calendar_url, file_hash[:16])
                break
            except Exception as exc:  # noqa: BLE001
                logger.warning("Calendar %s failed: %s", calendar_url, exc)

        # Persist .ots proof file
        if anchored:
            MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)
            with ots_path.open("wb") as fh:
                ts.serialize(fh)

        result = AnchorResult(
            file_hash=file_hash,
            ots_file=ots_path if anchored else None,
            anchored=anchored,
            simulated=False,
        )
        self._append_record(label, result)
        return result

    def stamp_file(self, path: Path, label: str = "") -> AnchorResult:
        """Read *path* and anchor its contents."""
        data = path.read_bytes()
        return self.stamp_bytes(data, label=label or path.name)

    def stamp_spec(self, spec: dict, label: str = "") -> AnchorResult:
        """Anchor a Python dict (JSON-serialised) — for logic registries."""
        data = json.dumps(spec, sort_keys=True, default=str).encode()
        return self.stamp_bytes(data, label=label)

    # ------------------------------------------------------------------
    # Audit events
    # ------------------------------------------------------------------

    def record_audit_event(
        self,
        event_type: str,
        content_hash: str,
        metadata: dict | None = None,
    ) -> None:
        """
        Append an immutable audit record to the local manifest.

        Parameters
        ----------
        event_type : str
            "BASELINE" or "DELTA".
        content_hash : str
            The content hash of the evaluated data packet.
        metadata : dict | None
            Optional extra context (e.g. suppression rate, pipeline stage).
        """
        record = {
            "event_type": event_type,
            "content_hash": content_hash,
            "timestamp": time.time(),
            "metadata": metadata or {},
        }
        self._records.append(record)
        _save_manifest(self._manifest_path, self._records)
        logger.debug("Audit event recorded | type=%s hash=%s", event_type, content_hash[:16])

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify_file(self, path: Path) -> bool:
        """
        Check whether *path* matches a previously anchored hash in the manifest.

        Returns True if the file's current hash appears in the manifest.
        This is a local consistency check; full Bitcoin verification requires
        the .ots proof file and a Bitcoin node / Esplora API.
        """
        current_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        for record in self._records:
            if record.get("file_hash") == current_hash:
                return True
        return False

    # ------------------------------------------------------------------
    # Manifest access
    # ------------------------------------------------------------------

    @property
    def manifest(self) -> list[dict]:
        return list(self._records)

    def export_manifest(self, path: Path | None = None) -> list[dict]:
        """Return manifest records, optionally writing to *path*."""
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(self._records, indent=2))
        return self._records

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _append_record(self, label: str, result: AnchorResult) -> None:
        record = {"label": label, **result.to_dict()}
        self._records.append(record)
        _save_manifest(self._manifest_path, self._records)
