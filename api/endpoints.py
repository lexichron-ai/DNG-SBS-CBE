"""
FastAPI gateway entry points for the DNG-SBS Cognitive Baseline Engine.

All routes are protected by Zero-Trust middleware (see api/middleware.py).
Raw semantic payloads are processed in-process only; only hashes and
compressed delta envelopes are returned to callers.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from api.middleware import ZeroTrustMiddleware, require_api_key
from core.baseline import StaticDataBaseline
from core.delta_isolation import DeltaIsolator
from core.logic_pass import DoubleNegativeLogicPass

logger = logging.getLogger("cbe.api")

# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

app = FastAPI(
    title="DNG-SBS Cognitive Baseline Engine",
    version="0.1.0",
    description=(
        "Data-proficiency orchestration layer that suppresses enterprise noise "
        "and forwards only Anomalous Deltas to downstream LLM gateways."
    ),
)

app.add_middleware(ZeroTrustMiddleware)

# ---------------------------------------------------------------------------
# Shared state (in-process singletons; swap for Redis/DB in production)
# ---------------------------------------------------------------------------

_baseline = StaticDataBaseline()
_logic_pass = DoubleNegativeLogicPass(_baseline)
_isolator = DeltaIsolator()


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


@app.post(
    "/baseline/ingest",
    response_model=IngestResponse,
    tags=["baseline"],
    dependencies=[Depends(require_api_key)],
)
async def ingest_baseline(body: IngestRequest) -> IngestResponse:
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
async def evaluate(body: EvaluateRequest) -> EvaluateResponse:
    """
    Stages 2 & 3: Run the Double-Negative Logic Pass and isolate deltas.

    Returns classification statistics and the content hashes of DELTA records
    only — no raw semantic content is exposed in the response.
    """
    if not _baseline.matrix:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Baseline is empty. POST to /baseline/ingest first.",
        )

    results = _logic_pass.evaluate_batch(body.records)
    _isolator.feed_batch(body.records, results)

    baseline_count = sum(1 for r in results if r.is_baseline)
    delta_count = sum(1 for r in results if r.is_delta)
    suppression_rate = baseline_count / len(results) if results else 0.0
    delta_hashes = [r.content_hash for r in results if r.is_delta]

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
    )


@app.post(
    "/payload/compile",
    response_model=DeltaPayloadResponse,
    tags=["pipeline"],
    dependencies=[Depends(require_api_key)],
)
async def compile_payload() -> DeltaPayloadResponse:
    """
    Compile accumulated DELTA records into a hyper-compressed payload.

    Flushes the isolator buffer and returns compression statistics.
    The compressed bytes are held server-side; request /payload/download
    to retrieve them (future endpoint).
    """
    payload = _isolator.compile()
    DeltaIsolator.compress(payload)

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
    "/stats",
    tags=["ops"],
    dependencies=[Depends(require_api_key)],
)
async def stats() -> dict:
    """Return running pipeline statistics."""
    return {
        "logic_pass": _logic_pass.stats,
        "baseline_size": len(_baseline),
    }
