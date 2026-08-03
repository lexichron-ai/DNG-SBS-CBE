"""
Integration Tests — HTTP-level API surface verification.

Exercises the full request-response cycle from Zero-Trust authentication
through all pipeline stages, using FastAPI's synchronous TestClient.

Environment set-up
------------------
``API_SECRET_KEY`` is injected via ``os.environ`` at module load time so that
``config.settings.Settings()`` is initialised with a known test key before any
application code is imported.
"""

from __future__ import annotations

import gzip
import json
import os

# Inject required env vars BEFORE importing any application module so that
# pydantic-settings picks up the test values when creating the Settings singleton.
os.environ.setdefault("API_SECRET_KEY", "test-integration-key-minimum-32chars!")
os.environ.setdefault("BASELINE_EXPORT_PATH", "/tmp/cbe_integration_test_baseline.json")

import pytest
from starlette.testclient import TestClient

import api.endpoints as _ep
from api.endpoints import (
    _baseline,
    _drift_monitor,
    _isolator,
    _logic_pass,
    app,
)

_TEST_KEY = os.environ["API_SECRET_KEY"]
_AUTH = {"X-API-Key": _TEST_KEY}

_NOISE_RECORDS = [
    {"type": "heartbeat", "status": "ok", "uptime": 0},
    "CONFIDENTIAL: attorney-client privileged communication.",
    {"log_level": "INFO", "message": "Cache hit", "key": "usr:1"},
]
_ANOMALY = {"alert": "disk_usage_critical", "pct": 99}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def client():
    """
    Module-scoped TestClient that exercises the lifespan context.

    State is reset to a known starting point so that tests are independent
    of whatever the lifespan may have seeded from templates.
    """
    # Reset all singletons to a clean state before the test session
    _baseline.matrix.clear()
    _baseline.structural_index.clear()
    _logic_pass.reset_stats()
    _isolator._reset()
    _drift_monitor.reset()
    _ep._last_payload = None
    _ep._cumulative_token_savings = 0

    with TestClient(app, raise_server_exceptions=True) as c:
        # Seed baseline with known noise records so evaluate tests work
        c.post("/baseline/ingest", json={"records": _NOISE_RECORDS}, headers=_AUTH)
        yield c


# ---------------------------------------------------------------------------
# Auth tests
# ---------------------------------------------------------------------------


class TestAuth:
    def test_missing_key_returns_401(self, client: TestClient) -> None:
        resp = client.post("/baseline/ingest", json={"records": []})
        assert resp.status_code == 401

    def test_wrong_key_returns_401(self, client: TestClient) -> None:
        resp = client.post(
            "/baseline/ingest",
            json={"records": []},
            headers={"X-API-Key": "wrong-key"},
        )
        assert resp.status_code == 401

    def test_healthz_requires_key(self, client: TestClient) -> None:
        resp = client.get("/healthz")
        assert resp.status_code == 401

    def test_healthz_with_valid_key(self, client: TestClient) -> None:
        resp = client.get("/healthz", headers=_AUTH)
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Baseline ingest tests
# ---------------------------------------------------------------------------


class TestBaselineIngest:
    def test_ingest_returns_correct_count(self, client: TestClient) -> None:
        resp = client.post(
            "/baseline/ingest",
            json={"records": _NOISE_RECORDS},
            headers=_AUTH,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ingested"] == len(_NOISE_RECORDS)
        assert len(data["hashes"]) == len(_NOISE_RECORDS)
        assert data["baseline_size"] >= len(_NOISE_RECORDS)

    def test_ingest_idempotent_hashes(self, client: TestClient) -> None:
        """Re-ingesting the same record must produce the same hash."""
        resp1 = client.post(
            "/baseline/ingest",
            json={"records": [_NOISE_RECORDS[0]]},
            headers=_AUTH,
        )
        resp2 = client.post(
            "/baseline/ingest",
            json={"records": [_NOISE_RECORDS[0]]},
            headers=_AUTH,
        )
        assert resp1.json()["hashes"] == resp2.json()["hashes"]


# ---------------------------------------------------------------------------
# Evaluate tests
# ---------------------------------------------------------------------------


class TestEvaluate:
    def test_empty_baseline_returns_409(self, client: TestClient) -> None:
        # Temporarily clear baseline
        saved = dict(_baseline.matrix)
        _baseline.matrix.clear()
        try:
            resp = client.post(
                "/evaluate",
                json={"records": [{"any": "data"}]},
                headers=_AUTH,
            )
            assert resp.status_code == 409
        finally:
            _baseline.matrix.update(saved)

    def test_known_noise_classified_as_baseline(self, client: TestClient) -> None:
        resp = client.post(
            "/evaluate",
            json={"records": _NOISE_RECORDS},
            headers=_AUTH,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["baseline_count"] == len(_NOISE_RECORDS)
        assert data["delta_count"] == 0
        assert data["suppression_rate"] == 1.0

    def test_anomaly_classified_as_delta(self, client: TestClient) -> None:
        resp = client.post(
            "/evaluate",
            json={"records": _NOISE_RECORDS + [_ANOMALY]},
            headers=_AUTH,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["delta_count"] == 1
        assert data["baseline_count"] == len(_NOISE_RECORDS)
        assert len(data["delta_hashes"]) == 1

    def test_evaluate_response_includes_drift(self, client: TestClient) -> None:
        resp = client.post(
            "/evaluate",
            json={"records": _NOISE_RECORDS},
            headers=_AUTH,
        )
        assert resp.status_code == 200
        drift = resp.json().get("drift")
        assert drift is not None
        assert "is_drifting" in drift
        assert "suppression_rate" in drift

    def test_suppression_rate_in_range(self, client: TestClient) -> None:
        resp = client.post(
            "/evaluate",
            json={"records": _NOISE_RECORDS},
            headers=_AUTH,
        )
        data = resp.json()
        assert 0.0 <= data["suppression_rate"] <= 1.0


# ---------------------------------------------------------------------------
# Payload compile & download tests
# ---------------------------------------------------------------------------


class TestPayload:
    def test_compile_returns_stats(self, client: TestClient) -> None:
        # Ensure at least one delta is pending
        client.post(
            "/evaluate",
            json={"records": [_ANOMALY]},
            headers=_AUTH,
        )
        resp = client.post("/payload/compile", headers=_AUTH)
        assert resp.status_code == 200
        data = resp.json()
        assert "compressed_size_bytes" in data
        assert "token_savings_estimate" in data
        assert "suppression_rate" in data

    def test_download_returns_valid_gzip(self, client: TestClient) -> None:
        # Produce a payload with a known anomaly
        client.post(
            "/evaluate",
            json={"records": [_ANOMALY]},
            headers=_AUTH,
        )
        client.post("/payload/compile", headers=_AUTH)

        resp = client.get("/payload/download", headers=_AUTH)
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/gzip"

        # Decompress and validate structure
        decompressed = json.loads(gzip.decompress(resp.content))
        assert "records" in decompressed
        assert "delta_count" in decompressed

    def test_download_404_without_payload(self, client: TestClient) -> None:
        _ep._last_payload = None
        resp = client.get("/payload/download", headers=_AUTH)
        assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Stats & metrics tests
# ---------------------------------------------------------------------------


class TestStats:
    def test_stats_returns_expected_keys(self, client: TestClient) -> None:
        resp = client.get("/stats", headers=_AUTH)
        assert resp.status_code == 200
        data = resp.json()
        assert "logic_pass" in data
        assert "baseline_size" in data
        assert "drift" in data
        assert "token_savings_cumulative" in data

    def test_token_savings_non_negative(self, client: TestClient) -> None:
        resp = client.get("/stats", headers=_AUTH)
        assert resp.json()["token_savings_cumulative"] >= 0


class TestMetrics:
    def test_metrics_returns_prometheus_text(self, client: TestClient) -> None:
        resp = client.get("/metrics", headers=_AUTH)
        assert resp.status_code == 200
        # Prometheus text format uses text/plain content type
        assert "text/plain" in resp.headers["content-type"]

    def test_metrics_exposes_required_gauges(self, client: TestClient) -> None:
        resp = client.get("/metrics", headers=_AUTH)
        body = resp.text
        assert "cbe_baseline_size" in body
        assert "cbe_suppression_rate" in body
        assert "cbe_token_savings_total" in body
        assert "cbe_drift_alert_count" in body
