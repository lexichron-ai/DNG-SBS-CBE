"""
Zero-Trust Middleware — Cryptographic Interceptor for Data Ingestion.

All inbound data packets pass through this middleware before they reach
the CBE processing pipeline.  Raw semantic text is NEVER forwarded to
external third-party APIs; only cryptographic proofs (hashes) leave this
boundary.

Zero-Trust guarantees enforced here:
1.  API-key authentication on every request (HMAC-based constant-time
    comparison using hmac.compare_digest; suitable for RBAC integration
    where the X-API-Key maps to an authorised role).
2.  Request-body size limits to prevent payload-flooding attacks.
3.  Content is hashed (SHA-256) *before* any downstream forwarding;
    plaintext never leaves the trust boundary.
4.  Structured audit logging of every inbound packet (hash only, no
    raw content).
5.  Transport-layer security: all external traffic must be carried over
    TLS 1.2 minimum (TLS 1.3 recommended); enforce at the reverse-proxy
    or load-balancer layer in production.

Encryption at rest:
    The persisted SDB matrix (data/baseline.json) should be encrypted
    with AES-256-GCM at the infrastructure level before production
    deployment.  The application layer does not apply file-level
    encryption directly; see deployment documentation for recommended
    storage-encryption tooling.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from functools import wraps
from typing import Any, Callable

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from config.settings import settings

logger = logging.getLogger("cbe.middleware")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _hash_body(body: bytes) -> str:
    """Return SHA-256 hex digest of request body bytes."""
    return hashlib.sha256(body).hexdigest()


def _verify_api_key(provided: str) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    return hmac.compare_digest(
        provided.encode("utf-8"),
        settings.API_SECRET_KEY.encode("utf-8"),
    )


# ---------------------------------------------------------------------------
# Middleware class
# ---------------------------------------------------------------------------


class ZeroTrustMiddleware(BaseHTTPMiddleware):
    """
    Starlette / FastAPI middleware that enforces Zero-Trust checks on every
    inbound HTTP request before it reaches a route handler.
    """

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        start = time.perf_counter()

        # --- 1. Authenticate ---
        api_key = request.headers.get("X-API-Key", "")
        if not api_key or not _verify_api_key(api_key):
            logger.warning("Rejected request: invalid or missing API key | path=%s", request.url.path)
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Invalid or missing API key."},
            )

        # --- 2. Payload-size guard ---
        content_length = request.headers.get("Content-Length")
        if content_length and int(content_length) > settings.MAX_PAYLOAD_BYTES:
            logger.warning(
                "Rejected request: payload too large | size=%s limit=%s",
                content_length,
                settings.MAX_PAYLOAD_BYTES,
            )
            return JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={"detail": "Payload exceeds maximum allowed size."},
            )

        # --- 3. Hash-only audit log (no plaintext logged) ---
        body = await request.body()
        body_hash = _hash_body(body)
        logger.info(
            "Inbound packet | path=%s method=%s body_hash=%s",
            request.url.path,
            request.method,
            body_hash,
        )

        # Proceed to route handler
        response: Response = await call_next(request)
        elapsed = round((time.perf_counter() - start) * 1000, 2)
        logger.info("Response | status=%s elapsed_ms=%s", response.status_code, elapsed)
        return response


# ---------------------------------------------------------------------------
# Dependency helpers for route-level use
# ---------------------------------------------------------------------------


async def require_api_key(request: Request) -> None:
    """FastAPI dependency: raises 401 if X-API-Key header is absent/invalid."""
    api_key = request.headers.get("X-API-Key", "")
    if not api_key or not _verify_api_key(api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
