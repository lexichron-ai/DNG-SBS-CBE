# DNG-SBS Cognitive Baseline Engine (CBE)

> **A data-proficiency orchestration layer that sits on top of LLM gateways to suppress redundant enterprise data and process only Anomalous Deltas.**

---

## Executive Brief

Modern enterprises pipe vast volumes of structured and unstructured data directly into LLM inference pipelines. The vast majority of this data is **static baseline noise** — legal boilerplate, repetitive sensor telemetry, standard log lines — that carries no informational delta. Processing it at inference time:

- Inflates token counts quadratically: **T(n) = n(n+1)/2** (Quadratic Context Tax)
- Drives up cloud expenditure through **Reasoning-Token Inflation**
- Increases attack surface by exposing raw enterprise data to external APIs

The CBE eliminates this inefficiency by applying a **three-stage cryptographic pipeline** before data ever reaches an LLM gateway.

---

## Core Theorem

The engine is grounded in the boolean double-negation identity:

```
¬(¬P) ≡ P
```

Where **P = "record is baseline noise"**.

If a data packet is provably *"not-not-baseline"*, it is mathematically equivalent to baseline and is **neutralised at the gateway** — no semantic parsing, no token spend, no external API call.

---

## Architecture

```
Inbound Data Stream
        │
        ▼
┌───────────────────────────────────────────────────────┐
│              Zero-Trust API Gateway                   │
│         (X-API-Key auth · payload size guard)         │
│         No raw plaintext leaves this boundary         │
└───────────────────┬───────────────────────────────────┘
                    │
        ┌───────────▼────────────┐
        │   Stage 1: SDB         │  core/baseline.py
        │   Static Data Baseline │
        │   Cryptographic Matrix │
        └───────────┬────────────┘
                    │  content hash + structural signature
        ┌───────────▼────────────┐
        │   Stage 2: Logic Pass  │  core/logic_pass.py
        │   ¬(¬P) ≡ P           │
        │   BASELINE → DROP      │
        │   DELTA    → FORWARD   │
        └───────────┬────────────┘
                    │  DELTA records only
        ┌───────────▼────────────┐
        │   Stage 3: Delta       │  core/delta_isolation.py
        │   Isolation &          │
        │   Compression          │
        └───────────┬────────────┘
                    │  hyper-compressed payload
                    ▼
        Downstream LLM Gateway
```

---

## Value Proposition

| Metric | Target |
|--------|--------|
| Baseline noise suppression rate | **≥ 75%** of inbound data |
| Cloud expenditure recovery | **≥ 75%** of token-driven spend |
| Attack surface reduction | Raw data never leaves the trust boundary |
| Audit trail | Immutable Bitcoin-anchored manifest (OpenTimestamps) |

---

## Pipeline Stages

### Stage 1 — Static Data Baseline (SDB)
**File:** `core/baseline.py`

Ingests raw data and constructs a **multi-dimensional cryptographic matrix**:
- SHA-256 **content hashes** for exact deduplication
- **Structural signatures** to catch paraphrased or schema-equivalent boilerplate
- Exportable / importable JSON matrix for persistence and audit

### Stage 2 — Double-Negative Logic Pass
**File:** `core/logic_pass.py`

Applies the **¬(¬P) ≡ P** theorem to each inbound record:
1. First negation: if content hash is absent from the SDB → DELTA (early exit)
2. Structural confirmation: verifies schema equivalence
3. Double-negative identity confirmed → BASELINE → **neutralised and dropped**

### Stage 3 — Anomalous Delta Isolation
**File:** `core/delta_isolation.py`

Event-driven processing triggered only by verifiable data drift:
- Deduplicates DELTA records within each event window
- Assembles a **hyper-compressed gzip transmission payload**
- Reports `token_savings_estimate` (chars saved ÷ 4)

---

## IP Governance — Forensic Trust Layer

**File:** `blockchain/anchoring.py`

All CBE specifications, logic registries, and audit manifests are anchored to the **Bitcoin blockchain** via [OpenTimestamps](https://opentimestamps.org/):
- Cryptographic proof of creation priority (immutable timestamp)
- Audit trail distinguishing "Neutralised Noise" vs "Processed Deltas"
- No third-party trust required — verifiable against the Bitcoin chain

---

## Security — Zero-Trust Protocol

**File:** `api/middleware.py`

- **Authentication:** `X-API-Key` header required on every request (constant-time comparison)
- **Payload guard:** requests exceeding `MAX_PAYLOAD_BYTES` are rejected before parsing
- **No plaintext egress:** only cryptographic hashes are logged or returned; raw semantic content never leaves the process boundary
- **Least-privilege container:** non-root user, minimal base image, no unnecessary packages

---

## Repository Structure

```
DNG-SBS-CBE/
├── .github/workflows/ci.yml      # CI/CD: test → build → security scan → deploy
├── api/
│   ├── endpoints.py              # FastAPI routes (ingest · evaluate · compile)
│   └── middleware.py             # Zero-Trust interceptor
├── core/
│   ├── baseline.py               # Stage 1: SDB & cryptographic matrix
│   ├── logic_pass.py             # Stage 2: ¬(¬P) ≡ P logic pass
│   └── delta_isolation.py        # Stage 3: delta isolation & compression
├── blockchain/
│   ├── anchoring.py              # OpenTimestamps Bitcoin anchoring
│   └── manifests/                # Anchored software manifests
├── config/
│   ├── sdb_templates.yaml        # Noise-category templates
│   └── settings.py               # Zero-Trust settings (env-var driven)
├── scripts/
│   ├── setup.sh                  # One-command local setup script
│   └── verify_manifest.py        # OTS manifest verification CLI
├── tests/
│   ├── test_logic.py             # Boolean identity verification
│   └── test_deflation.py         # Token-reduction benchmarks (75% target)
├── docker/Dockerfile             # Secure multi-stage container
├── docker-compose.yml            # Compose: CBE service + optional Prometheus
├── .env.example                  # Environment variable reference (copy to .env)
└── requirements.txt
```

---

## Quick Start

### Automated setup (recommended)

```bash
# 1. Clone and run the setup script — creates .venv, installs deps,
#    scaffolds .env, creates data directories, and runs tests.
bash scripts/setup.sh

# 2. Start with Docker Compose (single command after setup)
docker compose up --build
```

`docker compose up --build` will:
- Build the secure multi-stage container from `docker/Dockerfile`
- Read credentials from your `.env` file
- Persist the SDB matrix across restarts via a named Docker volume
- Expose the service on `http://localhost:8080`

The latest image built from `main` is also published to GHCR and can be
pulled directly:

```bash
docker pull ghcr.io/lexichron-ai/dng-sbs-cbe:latest
docker run -p 8080:8080 --env-file .env ghcr.io/lexichron-ai/dng-sbs-cbe:latest
```

---

### Manual setup

#### Local development

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Set required env vars
export API_SECRET_KEY="your-32-char-minimum-secret-key-here"

# 3. Start the service
uvicorn api.endpoints:app --host 0.0.0.0 --port 8080 --reload

# 4. Run tests
pytest tests/ -v
```

#### Docker (manual build)

```bash
# Build
docker build -f docker/Dockerfile -t dng-sbs-cbe:latest .

# Run (set API_SECRET_KEY via env)
docker run -p 8080:8080 \
  -e API_SECRET_KEY="your-32-char-minimum-secret-key-here" \
  dng-sbs-cbe:latest
```

### API Usage

```bash
# 1. Seed the baseline
curl -X POST http://localhost:8080/baseline/ingest \
  -H "X-API-Key: your-key" \
  -H "Content-Type: application/json" \
  -d '{"records": [{"type":"heartbeat","status":"ok"}]}'

# 2. Evaluate inbound data
curl -X POST http://localhost:8080/evaluate \
  -H "X-API-Key: your-key" \
  -H "Content-Type: application/json" \
  -d '{"records": [{"type":"heartbeat","status":"ok"}, {"alert":"disk_critical"}]}'

# 3. Compile delta payload
curl -X POST http://localhost:8080/payload/compile \
  -H "X-API-Key: your-key"
```

---

## Positioning

The CBE is a **complementary pre-processing layer** that sits upstream of:
- Standard LLM API gateways (e.g. Azure OpenAI, AWS Bedrock)
- Internal prompt optimisers and context managers
- Retrieval-Augmented Generation (RAG) pipelines

It does not replace these systems — it **starves them of noise** so they operate exclusively on high-value, anomalous signal.

---

## License

Proprietary. All rights reserved. System specifications are anchored to the Bitcoin blockchain via OpenTimestamps for IP governance and forensic timestamp proof.