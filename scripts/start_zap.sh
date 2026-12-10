#!/usr/bin/env bash
# scripts/start_zap.sh — start ZAP as a daemon on 127.0.0.1:8090
# Reads ZAP_API_KEY and ZAP_HEAP from .env in the repo root.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Load .env
if [[ -f "$REPO_ROOT/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "$REPO_ROOT/.env"
    set +a
fi

ZAP_API_KEY="${ZAP_API_KEY:-changeme}"
ZAP_HEAP="${ZAP_HEAP:--Xmx2g}"
ZAP_PORT="${ZAP_PORT:-8090}"
ZAP_HOST="127.0.0.1"

# Find the ZAP binary
ZAP_BIN="$(command -v zaproxy 2>/dev/null || command -v zap 2>/dev/null || echo "")"
if [[ -z "$ZAP_BIN" ]]; then
    # Try common Kali location
    if [[ -x "/usr/share/zaproxy/zap.sh" ]]; then
        ZAP_BIN="/usr/share/zaproxy/zap.sh"
    else
        echo "ERROR: Cannot find ZAP binary. Install zaproxy first."
        exit 1
    fi
fi

echo "Starting ZAP daemon on ${ZAP_HOST}:${ZAP_PORT} …"
echo "  Binary:  $ZAP_BIN"
echo "  Heap:    $ZAP_HEAP"
echo "  API key: ${ZAP_API_KEY:0:4}…"

# Start ZAP in daemon mode
"$ZAP_BIN" \
    -daemon \
    -host "$ZAP_HOST" \
    -port "$ZAP_PORT" \
    -config api.key="$ZAP_API_KEY" \
    -config api.addrs.addr.name='^(127\.0\.0\.1|localhost|zap)$' \
    -config api.addrs.addr.regex=true \
    "$ZAP_HEAP" \
    &

ZAP_PID=$!
echo "ZAP started with PID $ZAP_PID"

# Wait for ZAP API to become available
echo -n "Waiting for ZAP API "
for i in $(seq 1 30); do
    if curl -sf "http://${ZAP_HOST}:${ZAP_PORT}/JSON/core/view/version/?apikey=${ZAP_API_KEY}" >/dev/null 2>&1; then
        echo ""
        echo "✔ ZAP API ready at http://${ZAP_HOST}:${ZAP_PORT}"
        exit 0
    fi
    echo -n "."
    sleep 2
done

echo ""
echo "⚠  ZAP API did not become ready within 60 seconds."
echo "   Check ZAP logs for errors."
exit 1
