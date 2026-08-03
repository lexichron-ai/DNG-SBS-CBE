"""
FastAPI gateway entry points for the DNG-SBS Cognitive Baseline Engine.

All routes are protected by Zero-Trust middleware (see api/middleware.py).
Raw semantic payloads are processed in-process only; only hashes and
compressed delta envelopes are returned to callers.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, Gauge, generate_latest
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from api.middleware import ZeroTrustMiddleware, require_api_key
from config.settings import settings
from core.baseline import StaticDataBaseline
from core.delta_isolation import DeltaIsolator, DeltaPayload
from core.drift_monitor import BaselineDriftMonitor
from core.logic_pass import DoubleNegativeLogicPass
from core.templates import seed_from_templates

logger = logging.getLogger("cbe.api")

# ---------------------------------------------------------------------------
# Rate limiter — keyed on a hash of X-API-Key to avoid logging raw secrets
# ---------------------------------------------------------------------------


def _api_key_identifier(request: Request) -> str:
    """
    Return a short keyed-HMAC of the X-API-Key header for per-key rate limiting.

    Uses HMAC-SHA256 keyed on the server's API_SECRET_KEY so that the
    identifier is non-reversible without the server secret, and to avoid
    unauthenticated enumeration of key-space.
    """
    raw = request.headers.get("X-API-Key", "anonymous")
    return hmac.digest(
        settings.API_SECRET_KEY.encode(),
        raw.encode(),
        hashlib.sha256,
    ).hex()[:16]


limiter = Limiter(key_func=_api_key_identifier)

# ---------------------------------------------------------------------------
# Prometheus metrics gauges (updated lazily on each /metrics scrape)
# ---------------------------------------------------------------------------

_gauge_suppression_rate = Gauge(
    "cbe_suppression_rate",
    "Current baseline-noise suppression rate (0–1)",
)
_gauge_baseline_size = Gauge(
    "cbe_baseline_size",
    "Number of distinct entries in the SDB cryptographic matrix",
)
_gauge_token_savings = Gauge(
    "cbe_token_savings_total",
    "Cumulative estimated token savings from baseline suppression",
)
_gauge_drift_rate = Gauge(
    "cbe_drift_window_rate",
    "Suppression rate over the drift-monitor rolling window (0–1)",
)
_gauge_drift_alerts = Gauge(
    "cbe_drift_alert_count",
    "Number of drift alerts triggered since service start",
)

# ---------------------------------------------------------------------------
# Shared state (in-process singletons; swap for Redis/DB in production)
# ---------------------------------------------------------------------------

_baseline = StaticDataBaseline()
_logic_pass = DoubleNegativeLogicPass(_baseline)
_isolator = DeltaIsolator()
_drift_monitor = BaselineDriftMonitor(threshold=settings.TARGET_SUPPRESSION_RATE)
_last_payload: DeltaPayload | None = None
_cumulative_token_savings: int = 0

# ---------------------------------------------------------------------------
# Lifecycle — baseline persistence
# ---------------------------------------------------------------------------


def _load_baseline() -> None:
    """Load persisted SDB from disk on startup; fall back to template seeding."""
    path = settings.BASELINE_EXPORT_PATH
    if path.exists():
        try:
            loaded = StaticDataBaseline.load(path)
            _baseline.matrix = loaded.matrix
            _baseline.structural_index = loaded.structural_index
            _baseline._created_at = loaded._created_at
            logger.info("Loaded baseline from %s (%d entries)", path, len(_baseline))
            return
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not load baseline from %s: %s", path, exc)
    # No persisted baseline — seed from bundled templates
    count = seed_from_templates(_baseline)
    logger.info("Seeded baseline from templates (%d records)", count)


def _save_baseline() -> None:
    """Persist the current SDB matrix to disk on shutdown."""
    path = settings.BASELINE_EXPORT_PATH
    try:
        _baseline.export(path)
        logger.info("Persisted baseline to %s (%d entries)", path, len(_baseline))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not persist baseline to %s: %s", path, exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _load_baseline()
    yield
    _save_baseline()


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

app = FastAPI(
    title="DNG-SBS Cognitive Baseline Engine",
    version="0.2.0",
    description=(
        "Data-proficiency orchestration layer that suppresses enterprise noise "
        "and forwards only Anomalous Deltas to downstream LLM gateways."
    ),
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(ZeroTrustMiddleware)


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------


class IngestRequest(BaseModel):
    records: list[Any] = Field(..., description="Raw data records to ingest into the SDB.")


class IngestResponse(BaseModel):
    ingested: int
    hashes: list[str]
    baseline_size: int


class EvaluateRequest(BaseModel):
    records: list[Any] = Field(..., description="Data records to evaluate against the SDB.")


class EvaluateResponse(BaseModel):
    evaluated: int
    baseline_count: int
    delta_count: int
    suppression_rate: float
    delta_hashes: list[str]
    drift: dict


class DeltaPayloadResponse(BaseModel):
    raw_count: int
    delta_count: int
    suppression_rate: float
    token_savings_estimate: int
    compressed_size_bytes: int


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/healthz", tags=["ops"])
async def healthz() -> dict:
    """Liveness probe — returns 200 if the service is running."""
    return {"status": "ok"}


@app.get("/metrics", tags=["ops"])
async def metrics() -> Response:
    """
    Prometheus-compatible metrics endpoint.

    Exposes suppression rate, baseline size, token savings, and drift monitor
    state as Prometheus gauges.  Designed to be scraped by a Prometheus server
    or compatible collector.
    """
    lp_stats = _logic_pass.stats
    _gauge_suppression_rate.set(lp_stats["suppression_rate"])
    _gauge_baseline_size.set(len(_baseline))
    _gauge_token_savings.set(_cumulative_token_savings)
    drift_stats = _drift_monitor.stats
    if drift_stats["suppression_rate"] is not None:
        _gauge_drift_rate.set(drift_stats["suppression_rate"])
    _gauge_drift_alerts.set(drift_stats["alert_count"])

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post(
    "/baseline/ingest",
    response_model=IngestResponse,
    tags=["baseline"],
    dependencies=[Depends(require_api_key)],
)
@limiter.limit("30/minute")
async def ingest_baseline(request: Request, body: IngestRequest) -> IngestResponse:
    """
    Stage 1: Ingest records into the Static Data Baseline (SDB).

    Records submitted here are treated as *known noise*.  They build the
    cryptographic matrix used by subsequent logic-pass evaluations.
    """
    hashes = _baseline.ingest_batch(body.records)
    logger.info("Ingested %d records into SDB (total=%d)", len(hashes), len(_baseline))
    return IngestResponse(
        ingested=len(hashes),
        hashes=hashes,
        baseline_size=len(_baseline),
    )


@app.post(
    "/evaluate",
    response_model=EvaluateResponse,
    tags=["pipeline"],
    dependencies=[Depends(require_api_key)],
)
@limiter.limit("60/minute")
async def evaluate(request: Request, body: EvaluateRequest) -> EvaluateResponse:
    """
    Stages 2 & 3: Run the Double-Negative Logic Pass and isolate deltas.

    Returns classification statistics and the content hashes of DELTA records
    only — no raw semantic content is exposed in the response.  Also returns
    the current drift-monitor state so callers can detect baseline staleness.
    """
    global _cumulative_token_savings

    if not _baseline.matrix:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Baseline is empty. POST to /baseline/ingest first.",
        )

    results = _logic_pass.evaluate_batch(body.records)
    _isolator.feed_batch(body.records, results)

    # Feed drift monitor with per-record classifications
    _drift_monitor.record_batch([r.is_baseline for r in results])

    baseline_count = sum(1 for r in results if r.is_baseline)
    delta_count = sum(1 for r in results if r.is_delta)
    suppression_rate = baseline_count / len(results) if results else 0.0
    delta_hashes = [r.content_hash for r in results if r.is_delta]

    # Accumulate token savings estimate (suppressed records × ~200 chars ÷ 4)
    _cumulative_token_savings += (baseline_count * 200) // 4

    logger.info(
        "Evaluated %d records | baseline=%d delta=%d suppression=%.1f%%",
        len(results),
        baseline_count,
        delta_count,
        suppression_rate * 100,
    )

    return EvaluateResponse(
        evaluated=len(results),
        baseline_count=baseline_count,
        delta_count=delta_count,
        suppression_rate=round(suppression_rate, 4),
        delta_hashes=delta_hashes,
        drift=_drift_monitor.stats,
    )


@app.post(
    "/payload/compile",
    response_model=DeltaPayloadResponse,
    tags=["pipeline"],
    dependencies=[Depends(require_api_key)],
)
@limiter.limit("10/minute")
async def compile_payload(request: Request) -> DeltaPayloadResponse:
    """
    Compile accumulated DELTA records into a hyper-compressed payload.

    Flushes the isolator buffer and stores the result server-side.
    Retrieve the compressed bytes via GET /payload/download.
    """
    global _last_payload

    payload = _isolator.compile()
    DeltaIsolator.compress(payload)
    _last_payload = payload

    compressed_size = len(payload.compressed_bytes) if payload.compressed_bytes else 0
    logger.info(
        "Compiled payload | deltas=%d compressed_bytes=%d token_savings=%d",
        payload.delta_count,
        compressed_size,
        payload.token_savings_estimate,
    )

    return DeltaPayloadResponse(
        raw_count=payload.raw_count,
        delta_count=payload.delta_count,
        suppression_rate=round(payload.suppression_rate, 4),
        token_savings_estimate=payload.token_savings_estimate,
        compressed_size_bytes=compressed_size,
    )


@app.get(
    "/payload/download",
    tags=["pipeline"],
    dependencies=[Depends(require_api_key)],
)
@limiter.limit("30/minute")
async def download_payload(request: Request) -> Response:
    """
    Download the most recently compiled delta payload as a gzip-compressed blob.

    Returns 404 if no payload has been compiled yet.  Call POST /payload/compile
    first, then fetch the compressed bytes with this endpoint.
    """
    if _last_payload is None or _last_payload.compressed_bytes is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No compiled payload available. POST to /payload/compile first.",
        )
    return Response(
        content=_last_payload.compressed_bytes,
        media_type="application/gzip",
        headers={
            "Content-Disposition": "attachment; filename=delta_payload.json.gz",
        },
    )


@app.get(
    "/stats",
    tags=["ops"],
    dependencies=[Depends(require_api_key)],
)
async def stats() -> dict:
    """Return running pipeline statistics including drift monitor state."""
    return {
        "logic_pass": _logic_pass.stats,
        "baseline_size": len(_baseline),
        "drift": _drift_monitor.stats,
        "token_savings_cumulative": _cumulative_token_savings,
    }
