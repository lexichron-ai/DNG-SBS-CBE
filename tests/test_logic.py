"""
Tests: Checksum-and-Structural-Compare Verification Pass

Verifies that the DoubleNegativeLogicPass correctly classifies records as
BASELINE when both the SHA-256 content hash and structural signature match
a catalogued SDB entry, and as DELTA otherwise.
"""

from __future__ import annotations

import pytest

from core.baseline import StaticDataBaseline
from core.logic_pass import Classification, DoubleNegativeLogicPass

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def baseline() -> StaticDataBaseline:
    sdb = StaticDataBaseline()
    # Seed with representative noise entries
    sdb.ingest({"type": "heartbeat", "status": "ok", "uptime": 12345})
    sdb.ingest("CONFIDENTIAL: This message is attorney-client privileged.")
    sdb.ingest({"log_level": "INFO", "message": "Cache hit", "key": "user:42"})
    return sdb


@pytest.fixture()
def logic_pass(baseline: StaticDataBaseline) -> DoubleNegativeLogicPass:
    return DoubleNegativeLogicPass(baseline)


# ---------------------------------------------------------------------------
# Checksum-and-Structural-Compare Verification Pass
# ---------------------------------------------------------------------------


class TestDoubleNegativeIdentity:
    def test_exact_baseline_record_classified_as_baseline(
        self, logic_pass: DoubleNegativeLogicPass, baseline: StaticDataBaseline
    ) -> None:
        """Records identical to a catalogued entry must be BASELINE."""
        record = {"type": "heartbeat", "status": "ok", "uptime": 12345}
        result = logic_pass.evaluate(record)
        assert result.classification == Classification.BASELINE
        assert result.is_baseline
        assert not result.is_delta

    def test_unknown_record_classified_as_delta(
        self, logic_pass: DoubleNegativeLogicPass
    ) -> None:
        """Records not in the baseline must be DELTA — early exit on content-hash miss."""
        record = {"type": "intrusion_attempt", "src_ip": "1.2.3.4"}
        result = logic_pass.evaluate(record)
        assert result.classification == Classification.DELTA
        assert result.is_delta
        assert result.early_exit

    def test_modified_baseline_record_is_delta(
        self, logic_pass: DoubleNegativeLogicPass
    ) -> None:
        """A record with a mutated value must NOT match the baseline hash."""
        record = {"type": "heartbeat", "status": "CRITICAL", "uptime": 12345}
        result = logic_pass.evaluate(record)
        assert result.classification == Classification.DELTA

    def test_string_baseline_record(
        self, logic_pass: DoubleNegativeLogicPass
    ) -> None:
        """String records seeded into the baseline are correctly classified."""
        record = "CONFIDENTIAL: This message is attorney-client privileged."
        result = logic_pass.evaluate(record)
        assert result.is_baseline

    def test_suppression_rate_increases_with_baseline_hits(
        self, logic_pass: DoubleNegativeLogicPass, baseline: StaticDataBaseline
    ) -> None:
        """Running stats must reflect accurate suppression rate."""
        noise = [
            {"type": "heartbeat", "status": "ok", "uptime": 12345},
            {"log_level": "INFO", "message": "Cache hit", "key": "user:42"},
        ]
        anomaly = {"alert": "disk_usage_critical", "pct": 98}
        all_records = noise + [anomaly]

        for r in all_records:
            logic_pass.evaluate(r)

        stats = logic_pass.stats
        assert stats["baseline"] == 2
        assert stats["delta"] == 1
        assert abs(stats["suppression_rate"] - 2 / 3) < 0.01

    def test_batch_evaluation_length_matches_input(
        self, logic_pass: DoubleNegativeLogicPass, baseline: StaticDataBaseline
    ) -> None:
        """evaluate_batch must return one result per input record."""
        records = [
            {"type": "heartbeat", "status": "ok", "uptime": 12345},
            {"new_event": True},
            "CONFIDENTIAL: This message is attorney-client privileged.",
        ]
        results = logic_pass.evaluate_batch(records)
        assert len(results) == len(records)

    def test_filter_deltas_returns_only_anomalies(
        self, logic_pass: DoubleNegativeLogicPass, baseline: StaticDataBaseline
    ) -> None:
        """filter_deltas must exclude all baseline records."""
        records = [
            {"type": "heartbeat", "status": "ok", "uptime": 12345},  # baseline
            {"anomaly": "new_event"},                                  # delta
        ]
        deltas = logic_pass.filter_deltas(records)
        assert len(deltas) == 1
        assert deltas[0] == {"anomaly": "new_event"}

    def test_empty_baseline_classifies_everything_as_delta(self) -> None:
        """Without any seeded noise, all records are DELTA by definition."""
        empty_sdb = StaticDataBaseline()
        lp = DoubleNegativeLogicPass(empty_sdb)
        result = lp.evaluate({"any": "data"})
        assert result.is_delta

    def test_structural_match_flag_set_on_schema_delta(
        self, logic_pass: DoubleNegativeLogicPass, baseline: StaticDataBaseline
    ) -> None:
        """A record with baseline schema but novel values must be DELTA with structural_match=True."""
        # Same schema as seeded heartbeat, but uptime value changed
        record = {"type": "heartbeat", "status": "ok", "uptime": 99999}
        result = logic_pass.evaluate(record)
        assert result.is_delta
        assert result.structural_match  # schema recognised even though values differ
