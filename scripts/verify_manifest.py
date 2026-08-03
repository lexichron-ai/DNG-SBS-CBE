#!/usr/bin/env python3
"""
CBE OTS Manifest Verification CLI.

Provides two commands:

  verify <file>   — Verifies a file's SHA-256 against the local CBE manifest
                    and optionally attempts full Bitcoin-chain resolution via
                    the ``ots verify`` CLI when a .ots proof file is present.

  list            — Lists all records in the local manifest.

Usage
-----
    python scripts/verify_manifest.py verify path/to/file.py
    python scripts/verify_manifest.py verify path/to/file.py --ots path/to/proof.ots
    python scripts/verify_manifest.py list
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

# Allow running from the repository root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blockchain.anchoring import OpenTimestampsAnchor

_OTS_CLI = "ots"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return ""
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat(timespec="seconds")


def _bitcoin_verify(ots_path: Path) -> bool:
    """
    Attempt Bitcoin-chain verification via the ``ots verify`` CLI.

    Returns True on success, False if the tool is absent or verification
    is inconclusive.
    """
    if not shutil.which(_OTS_CLI):
        print(
            "  [skip] `ots` CLI not found — "
            "install with: pip install opentimestamps-client",
            file=sys.stderr,
        )
        return False

    result = subprocess.run(
        [_OTS_CLI, "verify", str(ots_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0:
        print(f"  [ok] Bitcoin-chain verification passed:\n    {result.stdout.strip()}")
        return True
    print(
        f"  [warn] Bitcoin-chain verification inconclusive:\n    {result.stderr.strip()}",
        file=sys.stderr,
    )
    return False


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_verify(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    if not file_path.exists():
        print(f"[error] File not found: {file_path}", file=sys.stderr)
        return 1

    current_hash = _sha256_file(file_path)
    print(f"File    : {file_path}")
    print(f"SHA-256 : {current_hash}")

    anchor = OpenTimestampsAnchor()
    matches = [r for r in anchor.manifest if r.get("file_hash") == current_hash]

    if matches:
        for match in matches:
            print("\n[ok] Record found in CBE manifest:")
            print(f"  Label     : {match.get('label', '(none)')}")
            print(f"  Anchored  : {match.get('anchored', False)}")
            print(f"  Simulated : {match.get('simulated', False)}")
            print(f"  Timestamp : {_fmt_ts(match.get('timestamp'))}")
            ots_file = match.get("ots_file")
            if ots_file:
                print(f"  OTS file  : {ots_file}")
    else:
        print("\n[warn] Hash not found in manifest.", file=sys.stderr)

    # Determine the .ots proof file to use for chain verification
    ots_override = getattr(args, "ots", None)
    ots_file_path: str | None = ots_override or (
        matches[0].get("ots_file") if matches else None
    )

    if ots_file_path:
        ots_path = Path(ots_file_path)
        if ots_path.exists():
            print(f"\nAttempting Bitcoin-chain verification using {ots_path} …")
            _bitcoin_verify(ots_path)
        else:
            print(
                f"\n[skip] OTS proof file not found: {ots_path}",
                file=sys.stderr,
            )

    return 0 if matches else 1


def cmd_list(_args: argparse.Namespace) -> int:
    anchor = OpenTimestampsAnchor()
    records = anchor.manifest

    if not records:
        print("Manifest is empty — no records have been anchored yet.")
        return 0

    print(f"CBE Manifest — {len(records)} record(s)\n")
    header = f"{'#':<4} {'Label / Event':<32} {'Hash (first 16)':<18} {'Anchored':<10} Timestamp"
    print(header)
    print("-" * len(header))

    for i, record in enumerate(records, 1):
        label = str(record.get("label", record.get("event_type", "")))
        file_hash = (record.get("file_hash", record.get("content_hash", "")) or "")[:16]
        anchored = str(record.get("anchored", ""))
        ts = _fmt_ts(record.get("timestamp"))
        print(f"{i:<4} {label:<32} {file_hash:<18} {anchored:<10} {ts}")

    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_manifest",
        description="CBE OpenTimestamps Manifest Verification CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    verify_p = sub.add_parser(
        "verify",
        help="Verify a file against the local manifest and Bitcoin chain.",
    )
    verify_p.add_argument("file", help="Path to the file to verify.")
    verify_p.add_argument(
        "--ots",
        metavar="OTS_FILE",
        help="Override path to the .ots proof file for Bitcoin-chain verification.",
    )

    sub.add_parser("list", help="List all records in the local manifest.")

    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "list":
        return cmd_list(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
