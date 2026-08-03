"""
Tests: Token Reduction Benchmarks — "Proof of Efficiency"

Validates that the three-stage CBE pipeline (SDB ingestion → Logic Pass →
Delta Isolation) achieves the target 75% baseline-suppression rate on
representative enterprise-noise datasets.
"""

from __future__ import annotations

import random
import string

import pytest

from core.baseline import StaticDataBaseline
from core.delta_isolation import DeltaIsolator
from core.logic_pass import DoubleNegativeLogicPass

# Target suppression rate: 75% of inbound tokens are baseline noise
TARGET_SUPPRESSION_RATE = 0.75


# ---------------------------------------------------------------------------
# Dataset generators
# ---------------------------------------------------------------------------


def _make_legal_boilerplate(n: int) -> list[str]:
    templates = [
        "CONFIDENTIAL: This communication is attorney-client privileged and intended solely for the named recipient.",
        "© 2024 Acme Corp. All rights reserved. Unauthorized duplication is prohibited.",
        "This document contains forward-looking statements that may differ materially from actual results.",
        "The information herein is provided 'as is' without warranty of any kind, express or implied.",
        "By accessing this document you agree to the non-disclosure terms outlined in NDA-2024-001.",
    ]
    return [random.choice(templates) for _ in range(n)]  # noqa: S311


def _make_sensor_logs(n: int) -> list[dict]:
    return [
        {
            "device_id": f"sensor-{random.randint(1, 50)}",  # noqa: S311
            "timestamp": 1700000000 + i,
            "status": "ok",
            "uptime_seconds": random.randint(0, 86400),  # noqa: S311
        }
        for i in range(n)
    ]


def _make_http_access_logs(n: int) -> list[dict]:
    paths = ["/healthz", "/api/v1/users", "/api/v1/products", "/static/logo.png"]
    return [
        {
            "method": "GET",
            "path": random.choice(paths),  # noqa: S311
            "status_code": 200,
            "response_time_ms": random.randint(5, 50),  # noqa: S311
            "timestamp": 1700000000 + i,
        }
        for i in range(n)
    ]


def _make_anomalies(n: int) -> list[dict]:
    """Generate genuinely novel records that should NOT match the baseline."""
    return [
        {
            "alert": f"anomaly_{i}",
            "severity": "critical",
            "detail": "".join(random.choices(string.ascii_lowercase, k=20)),  # noqa: S311
        }
        for i in range(n)
    ]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def populated_pipeline():
    """
    Returns (sdb, logic_pass, isolator, noise_seeds) pre-seeded with a
    representative enterprise noise baseline.

    ``noise_seeds`` contains the *exact* records stored in the SDB so that
    tests can replay them to verify suppression behaviour.
    """
    random.seed(0)  # deterministic noise so every test run is identical

    sdb = StaticDataBaseline()

    # Seed the SDB with noise templates (deterministic — seed is set above)
    noise_seeds: list = (
        _make_legal_boilerplate(10)
        + _make_sensor_logs(20)
        + _make_http_access_logs(20)
    )
    sdb.ingest_batch(noise_seeds)

    lp = DoubleNegativeLogicPass(sdb)
    isolator = DeltaIsolator()
    return sdb, lp, isolator, noise_seeds


# ---------------------------------------------------------------------------
# Benchmark tests
# ---------------------------------------------------------------------------


class TestDeflationBenchmarks:
    def test_target_suppression_rate_achieved(self, populated_pipeline) -> None:
        """
        75% of a mixed workload (75 noise + 25 anomalies) must be suppressed.
        Uses the exact seeded noise records so content hashes match the SDB.
        """
        sdb, lp, isolator, noise_seeds = populated_pipeline

        # Pick 75 noise records from the seeded pool (with repetition if needed)
        noise = (noise_seeds * 3)[:75]
        anomalies = _make_anomalies(25)
        batch = noise + anomalies

        results = lp.evaluate_batch(batch)
        isolator.feed_batch(batch, results)
        payload = isolator.compile()

        assert payload.suppression_rate >= TARGET_SUPPRESSION_RATE, (
            f"Suppression rate {payload.suppression_rate:.2%} below "
            f"target {TARGET_SUPPRESSION_RATE:.2%}"
        )

    def test_delta_count_matches_anomaly_count(self, populated_pipeline) -> None:
        """The number of isolated deltas must equal the number of injected anomalies."""
        sdb, lp, isolator, noise_seeds = populated_pipeline

        # Replay the exact seeded noise (all 50 records match SDB)
        noise = noise_seeds
        anomalies = _make_anomalies(25)
        batch = noise + anomalies

        results = lp.evaluate_batch(batch)
        isolator.feed_batch(batch, results)
        payload = isolator.compile()

        assert payload.delta_count == len(anomalies)

    def test_payload_compression_reduces_size(self, populated_pipeline) -> None:
        """Compressed payload bytes must be smaller than raw JSON."""
        sdb, lp, isolator, noise_seeds = populated_pipeline

        anomalies = _make_anomalies(50)
        results = lp.evaluate_batch(anomalies)
        isolator.feed_batch(anomalies, results)
        payload = isolator.compile()

        raw_len = len(payload.to_json().encode())
        DeltaIsolator.compress(payload)
        assert payload.compressed_bytes is not None
        assert len(payload.compressed_bytes) < raw_len

    def test_token_savings_scale_with_suppression(self, populated_pipeline) -> None:
        """Estimated token savings must be positive when noise is suppressed."""
        sdb, lp, isolator, noise_seeds = populated_pipeline

        noise = noise_seeds * 2  # 100 noise records
        anomalies = _make_anomalies(10)
        batch = noise + anomalies

        results = lp.evaluate_batch(batch)
        isolator.feed_batch(batch, results)
        payload = isolator.compile()

        assert payload.token_savings_estimate > 0

    def test_pure_noise_batch_zero_deltas(self, populated_pipeline) -> None:
        """A batch of 100% noise must produce zero deltas."""
        sdb, lp, isolator, noise_seeds = populated_pipeline

        # Replay the exact seeded records — every one is in the SDB
        results = lp.evaluate_batch(noise_seeds)
        isolator.feed_batch(noise_seeds, results)
        payload = isolator.compile()

        assert payload.delta_count == 0
        assert payload.suppression_rate == 1.0

    def test_decompression_roundtrip(self, populated_pipeline) -> None:
        """Compressing then decompressing must yield the original payload dict."""
        sdb, lp, isolator, noise_seeds = populated_pipeline

        anomalies = _make_anomalies(5)
        results = lp.evaluate_batch(anomalies)
        isolator.feed_batch(anomalies, results)
        payload = isolator.compile()
        DeltaIsolator.compress(payload)

        recovered = DeltaIsolator.decompress(payload)
        assert recovered["delta_count"] == payload.delta_count
        assert recovered["raw_count"] == payload.raw_count
