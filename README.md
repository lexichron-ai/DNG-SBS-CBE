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

## Core Design

The CBE is an **in-line preprocessing microservice** that performs deterministic
delta detection and gateway-layer redaction.  It sits upstream of any LLM
inference gateway and applies a **checksum-and-structural-compare** verification
pass to every inbound data record.

Records that are logically not-different from a registered Static Data Baseline
(SDB) entry are **redacted at the gateway** — no semantic parsing, no token
spend, no external API call.  Only verified Anomalous Deltas are forwarded
downstream.

```
Inbound record
  → SHA-256 content-hash lookup against SDB
    → match: structural-signature comparison
      → both match: BASELINE → gateway-layer redaction (string discarded)
      → mismatch:   DELTA    → forward downstream
    → no match: DELTA → forward downstream
```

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
        │   Checksum + Structure │
        │   BASELINE → REDACT    │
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

The SDB is the **in-line preprocessing microservice** that builds and persists the
cryptographic reference matrix.  On each call to `POST /baseline/ingest`:
- A SHA-256 **content hash** is computed for each record (exact deduplication).
- A **structural signature** is derived from the record's schema shape
  (catches paraphrased or schema-equivalent boilerplate regardless of value changes).
- Both fingerprints are stored in the exportable/importable SDB JSON matrix.

Security: the persisted `data/baseline.json` should be encrypted at rest with
AES-256-GCM at the infrastructure layer.  Transport is protected by TLS 1.2/1.3.

### Stage 2 — Checksum-and-Structural-Compare Verification Pass
**File:** `core/logic_pass.py`

A deterministic two-factor identity check executed for each inbound record:
1. **Content-hash lookup:** SHA-256 digest computed and compared against the SDB matrix.
   No match → record is not a registered noise entry → **DELTA** (early exit).
2. **Structural-signature confirmation:** verifies that the record's schema shape
   also appears in the SDB structural index.
3. **Both checks pass → BASELINE** → gateway-layer redaction of the logically
   not-different string; the record is discarded without semantic parsing.

All comparisons operate on HMAC-verified SHA-256 digests.  RBAC role enforcement
is applied upstream by `api/middleware.py`.

### Stage 3 — Anomalous Delta Isolation
**File:** `core/delta_isolation.py`

Receives only records that survived Stage 2 as DELTA:
- Deduplicates DELTA records within each event window.
- Assembles a gzip-compressed JSON transmission payload.
- Reports `token_savings_estimate` (chars saved ÷ 4).
- The compiled payload envelope includes an HMAC-SHA-256 integrity digest for
  verification by the downstream receiver.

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

- **Authentication:** `X-API-Key` header required on every request (HMAC-based
  constant-time comparison via `hmac.compare_digest`; integrates with RBAC
  role mapping at the gateway layer).
- **Payload guard:** requests exceeding `MAX_PAYLOAD_BYTES` are rejected before parsing.
- **No plaintext egress:** only SHA-256 cryptographic hashes are logged or returned;
  raw semantic content never leaves the process boundary.
- **Transport security:** TLS 1.2 minimum / TLS 1.3 recommended; enforce at the
  reverse-proxy or load-balancer layer.
- **Encryption at rest:** the persisted SDB matrix (`data/baseline.json`) must be
  encrypted with AES-256-GCM at the infrastructure level before production
  deployment.
- **Least-privilege container:** non-root user, minimal base image, no unnecessary
  packages.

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
│   ├── logic_pass.py             # Stage 2: checksum-and-structural-compare verification pass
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