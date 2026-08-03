"""
SDB Templates Loader — seeds a StaticDataBaseline from sdb_templates.yaml.

Converts the declarative noise-category templates into synthetic seed records
that pre-populate the cryptographic matrix with structural signatures for
common enterprise noise patterns.

Record generation strategy
--------------------------
* ``text_block`` patterns  — the first keyword phrase is ingested as a string
  record, establishing an exact-match fingerprint for verbatim boilerplate.
* ``dict_schema`` patterns — a placeholder dict is built from ``schema_keys``
  with ``None`` values, registering the structural signature so that records
  sharing the same schema shape are flagged as structurally baseline-like.

Note: exact-content suppression of real data still requires operators to call
``POST /baseline/ingest`` with representative production records.  Template
seeding provides structural context that enriches ``LogicPassResult.structural_match``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from core.baseline import StaticDataBaseline

logger = logging.getLogger("cbe.templates")

_TEMPLATES_PATH = Path(__file__).parent.parent / "config" / "sdb_templates.yaml"


def _load_yaml(path: Path) -> dict:
    with path.open("r") as fh:
        return yaml.safe_load(fh) or {}


def _records_from_pattern(pattern: dict) -> list[Any]:
    """Generate seed records for a single template pattern entry."""
    structural_type = pattern.get("structural_type", "")
    records: list[Any] = []

    if structural_type == "text_block":
        keywords = pattern.get("keywords", [])
        if keywords:
            records.append(keywords[0])

    elif structural_type == "dict_schema":
        schema_keys = pattern.get("schema_keys", [])
        if schema_keys:
            records.append({k: None for k in schema_keys})

    return records


def seed_from_templates(
    baseline: StaticDataBaseline,
    path: Path = _TEMPLATES_PATH,
) -> int:
    """
    Load the YAML template file at *path* and ingest synthetic seed records
    into *baseline*.

    Parameters
    ----------
    baseline : StaticDataBaseline
        The SDB instance to seed.
    path : Path
        Path to the YAML templates file (defaults to config/sdb_templates.yaml).

    Returns
    -------
    int
        Number of records ingested.
    """
    try:
        data = _load_yaml(path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not load SDB templates from %s: %s", path, exc)
        return 0

    ingested = 0
    for category, category_data in data.items():
        if not isinstance(category_data, dict):
            continue
        patterns = category_data.get("patterns", [])
        for pattern in patterns:
            for record in _records_from_pattern(pattern):
                baseline.ingest(record)
                ingested += 1
        logger.debug("Seeded category '%s' from templates", category)

    logger.info("Seeded %d template records into SDB from %s", ingested, path)
    return ingested
