#!/usr/bin/env bash
# scripts/setup_kali.sh — idempotent Kali ARM64 bootstrap for WAVSAF
# Run from the repository root:  bash scripts/setup_kali.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# ── 1. Architecture check ────────────────────────────────────────────────
ARCH="$(dpkg --print-architecture 2>/dev/null || echo unknown)"
if [[ "$ARCH" != "arm64" ]]; then
    echo "ERROR: This script requires Kali ARM64 (dpkg arch = arm64)."
    echo "       Detected: $ARCH"
    exit 1
fi
echo "✔ Architecture: $ARCH"

# ── 2. System packages ──────────────────────────────────────────────────
echo "Installing system packages …"
sudo apt-get update -qq

# Scanners available via apt on Kali ARM64
sudo apt-get install -y -qq \
    zaproxy \
    nikto \
    whatweb \
    wapiti \
    sqlmap \
    testssl.sh \
    2>/dev/null || true

# WeasyPrint system dependencies
sudo apt-get install -y -qq \
    libpango1.0-dev \
    libcairo2-dev \
    libgdk-pixbuf2.0-dev \
    libffi-dev \
    shared-mime-info \
    2>/dev/null || true

# Docker
if ! command -v docker &>/dev/null; then
    echo "Installing Docker …"
    sudo apt-get install -y -qq docker.io docker-compose
    sudo systemctl enable --now docker
    sudo usermod -aG docker "$USER" || true
    echo "⚠  Log out and back in for Docker group membership to take effect."
else
    echo "✔ Docker already installed"
fi

# Python venv support
sudo apt-get install -y -qq python3-venv python3-pip 2>/dev/null || true

# ── 3. Go tools (nuclei, dalfox) ────────────────────────────────────────
# These are Go projects; install via go install for ARM64 support.
if ! command -v go &>/dev/null; then
    echo "Installing Go …"
    sudo apt-get install -y -qq golang-go
fi

export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$GOPATH/bin:$PATH"

if ! command -v nuclei &>/dev/null; then
    echo "Installing Nuclei via go install …"
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
else
    echo "✔ Nuclei already installed: $(nuclei -version 2>&1 | head -1)"
fi

if ! command -v dalfox &>/dev/null; then
    echo "Installing Dalfox via go install …"
    go install github.com/hahwul/dalfox/v2@latest
else
    echo "✔ Dalfox already installed: $(dalfox version 2>&1 | head -1)"
fi

# Persist Go bin in PATH for future logins
GO_PATH_LINE='export PATH="$HOME/go/bin:$PATH"'
if ! grep -qF 'go/bin' "$HOME/.bashrc" 2>/dev/null; then
    echo "" >> "$HOME/.bashrc"
    echo "# Added by WAVSAF setup — Go tools (nuclei, dalfox)" >> "$HOME/.bashrc"
    echo "$GO_PATH_LINE" >> "$HOME/.bashrc"
    echo "✔ Added \$HOME/go/bin to ~/.bashrc"
else
    echo "✔ Go PATH already in ~/.bashrc"
fi

# ── 4. Python virtual environment ───────────────────────────────────────
if [[ ! -d "$REPO_ROOT/.venv" ]]; then
    echo "Creating Python venv …"
    python3 -m venv "$REPO_ROOT/.venv"
fi

# shellcheck disable=SC1091
source "$REPO_ROOT/.venv/bin/activate"

echo "Installing WAVSAF in editable mode …"
pip install --upgrade pip -q
pip install -e ".[dev]" -q

# ── 5. .env file ────────────────────────────────────────────────────────
if [[ ! -f "$REPO_ROOT/.env" ]]; then
    cp "$REPO_ROOT/.env.example" "$REPO_ROOT/.env"
    echo "✔ Created .env from .env.example — edit ZAP_API_KEY before first use."
else
    echo "✔ .env already exists"
fi

# ── 6. Summary ──────────────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════"
echo "  WAVSAF Kali setup complete."
echo "  Activate the venv:  source .venv/bin/activate"
echo "  Check readiness:    wavsaf doctor"
echo "═══════════════════════════════════════════════"
