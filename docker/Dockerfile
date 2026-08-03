# ============================================================
# DNG-SBS Cognitive Baseline Engine — Secure Container Image
# ============================================================
# Zero-Trust delivery: minimal surface area, non-root user,
# read-only filesystem where possible.

FROM python:3.12-slim AS base

# --- Build metadata ---
LABEL org.opencontainers.image.title="DNG-SBS Cognitive Baseline Engine" \
      org.opencontainers.image.description="Data-proficiency orchestration layer — suppresses enterprise noise, forwards Anomalous Deltas." \
      org.opencontainers.image.source="https://github.com/lexichron-ai/DNG-SBS-CBE" \
      org.opencontainers.image.version="0.1.0"

# --- System hardening ---
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for Zero-Trust principle of least privilege
RUN groupadd --gid 1001 cbe \
    && useradd --uid 1001 --gid cbe --shell /bin/sh --create-home cbe

# --- Dependencies stage ---
FROM base AS deps

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# --- Runtime stage ---
FROM base AS runtime

WORKDIR /app

# Copy installed packages from deps stage
COPY --from=deps /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=deps /usr/local/bin /usr/local/bin

# Copy application source
COPY --chown=cbe:cbe api/       ./api/
COPY --chown=cbe:cbe core/      ./core/
COPY --chown=cbe:cbe blockchain/ ./blockchain/
COPY --chown=cbe:cbe config/    ./config/

# Create writable data & manifest directories
RUN mkdir -p /app/data /app/blockchain/manifests \
    && chown -R cbe:cbe /app/data /app/blockchain/manifests

# Switch to non-root
USER cbe

# Expose service port (configure via SERVICE_PORT env var)
EXPOSE 8080

# Healthcheck — liveness probe
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${SERVICE_PORT:-8080}/healthz || exit 1

# Default environment — OVERRIDE API_SECRET_KEY in production
ENV SERVICE_HOST=0.0.0.0 \
    SERVICE_PORT=8080 \
    LOG_LEVEL=INFO \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

ENTRYPOINT ["python", "-m", "uvicorn"]
CMD ["api.endpoints:app", "--host", "0.0.0.0", "--port", "8080", "--log-level", "info"]
