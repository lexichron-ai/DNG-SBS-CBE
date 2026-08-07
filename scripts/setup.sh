#!/usr/bin/env bash
# ============================================================
# DNG-SBS Cognitive Baseline Engine — Local Setup Script
# ============================================================
# Sets up a Python virtual environment, installs dependencies,
# creates required directories, and generates a .env file from
# .env.example if one does not already exist.
#
# Usage:
#   bash scripts/setup.sh
# ============================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="$REPO_ROOT/.venv"
ENV_FILE="$REPO_ROOT/.env"
ENV_EXAMPLE="$REPO_ROOT/.env.example"

# ── Colours ────────────────────────────────────────────────
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
RESET='\033[0m'

info()    { echo -e "${GREEN}[setup]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[warn]${RESET}  $*"; }
error()   { echo -e "${RED}[error]${RESET} $*" >&2; }

# ── 1. Python check ────────────────────────────────────────
info "Checking Python version …"
PYTHON=$(command -v python3 || command -v python || true)
if [[ -z "$PYTHON" ]]; then
    error "Python 3.11+ is required but was not found in PATH."
    exit 1
fi

PY_VERSION_INFO=$("$PYTHON" -c "import sys; v=sys.version_info; print(f'{v.major}.{v.minor} {v.major} {v.minor}')")
PY_VERSION=$(echo "$PY_VERSION_INFO" | cut -d' ' -f1)
PY_MAJOR=$(echo "$PY_VERSION_INFO" | cut -d' ' -f2)
PY_MINOR=$(echo "$PY_VERSION_INFO" | cut -d' ' -f3)

if [[ "$PY_MAJOR" -lt 3 ]] || [[ "$PY_MAJOR" -eq 3 && "$PY_MINOR" -lt 11 ]]; then
    error "Python 3.11+ is required; found $PY_VERSION."
    exit 1
fi

info "Python $PY_VERSION found at $PYTHON"

# ── 2. Virtual environment ─────────────────────────────────
if [[ -d "$VENV_DIR" ]]; then
    info "Virtual environment already exists at $VENV_DIR — skipping creation."
else
    info "Creating virtual environment at $VENV_DIR …"
    "$PYTHON" -m venv "$VENV_DIR"
fi

# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

info "Installing / upgrading dependencies from requirements.txt …"
pip install --quiet --upgrade pip
pip install --quiet -r "$REPO_ROOT/requirements.txt"

# ── 3. Required directories ────────────────────────────────
info "Creating required data directories …"
mkdir -p "$REPO_ROOT/data"
mkdir -p "$REPO_ROOT/blockchain/manifests"

# ── 4. .env file ───────────────────────────────────────────
if [[ -f "$ENV_FILE" ]]; then
    info ".env file already exists — skipping generation."
else
    info "No .env file found.  Generating from $ENV_EXAMPLE …"
    cp "$ENV_EXAMPLE" "$ENV_FILE"

    # Prompt for the API secret key
    echo ""
    echo -e "${YELLOW}Action required:${RESET} Set a strong API_SECRET_KEY (min 32 chars)."
    echo "  You can generate one with:"
    echo "    python -c \"import secrets; print(secrets.token_hex(32))\""
    echo ""
    read -rp "  Enter API_SECRET_KEY (leave blank to use placeholder and edit later): " USER_KEY
    if [[ -n "$USER_KEY" ]]; then
        if [[ "${#USER_KEY}" -lt 32 ]]; then
            warn "Key is shorter than 32 characters — service will refuse to start until you set a valid key in .env."
        fi
        # Replace the placeholder in the copied .env safely using Python
        # to avoid sed metacharacter issues with arbitrary key values.
        "$PYTHON" - "$ENV_FILE" "$USER_KEY" <<'PYEOF'
import sys, pathlib
env_file, new_key = pathlib.Path(sys.argv[1]), sys.argv[2]
placeholder = "API_SECRET_KEY=CHANGE_ME_USE_A_32_CHAR_MIN_SECRET_HERE"
replacement = f"API_SECRET_KEY={new_key}"
env_file.write_text(env_file.read_text().replace(placeholder, replacement, 1))
PYEOF
        info "API_SECRET_KEY written to .env."
    else
        warn "Placeholder value retained.  Edit .env before starting the service."
    fi
fi

# ── 5. Smoke-test the installation ─────────────────────────
info "Running unit tests to verify the environment …"
cd "$REPO_ROOT"
if pytest tests/ -q --tb=short; then
    info "All tests passed."
else
    warn "Some tests failed.  Review the output above before starting the service."
fi

# ── 6. Quick-start summary ─────────────────────────────────
echo ""
echo -e "${GREEN}========================================================${RESET}"
echo -e "${GREEN} CBE setup complete!${RESET}"
echo -e "${GREEN}========================================================${RESET}"
echo ""
echo "  Activate the virtual environment:"
echo "    source .venv/bin/activate"
echo ""
echo "  Start the service (local dev):"
echo "    uvicorn api.endpoints:app --host 0.0.0.0 --port 8080 --reload"
echo ""
echo "  Start with Docker Compose:"
echo "    docker compose up --build"
echo ""
echo "  Run tests:"
echo "    pytest tests/ -v"
echo ""
echo "  API key header for requests: X-API-Key: <your key from .env>"
echo ""
