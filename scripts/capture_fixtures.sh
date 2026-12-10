#!/usr/bin/env bash
# scripts/capture_fixtures.sh — captures real tool output on Kali for test fixtures.
# Run from the repo root: bash scripts/capture_fixtures.sh
# Requires: all scanners installed, Juice Shop running on 127.0.0.1:3000
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURES_DIR="$REPO_ROOT/tests/fixtures"
TARGET="http://127.0.0.1:3000"

# Check allow-list
source "$REPO_ROOT/.venv/bin/activate"
python3 -c "
from wavsaf.guard import TargetGuard
TargetGuard().check('$TARGET')
print('✔ Target is on the allow-list')
"

mkdir -p "$FIXTURES_DIR"/{zap,nuclei,wapiti,nikto,whatweb,testssl,sqlmap,dalfox}

echo "=== Capturing ZAP alerts ==="
ZAP_API_KEY="${ZAP_API_KEY:-changeme}"
curl -s "http://127.0.0.1:8090/JSON/core/view/alerts/?apikey=${ZAP_API_KEY}&baseurl=${TARGET}&start=0&count=50" \
  | python3 -m json.tool > "$FIXTURES_DIR/zap/alerts.json" 2>/dev/null || echo "⚠ ZAP capture failed"

echo "=== Capturing Nuclei output ==="
nuclei -target "$TARGET" -jsonl -output "$FIXTURES_DIR/nuclei/output.jsonl" \
  -rate-limit 5 -timeout 10 -silent -no-color 2>/dev/null || echo "⚠ Nuclei capture failed"

echo "=== Capturing Wapiti output ==="
wapiti -u "$TARGET" -f json -o "$FIXTURES_DIR/wapiti/output.json" \
  --max-links-per-page 20 --max-scan-time 120 2>/dev/null || echo "⚠ Wapiti capture failed"

echo "=== Capturing Nikto output ==="
nikto -h 127.0.0.1 -p 3000 -Format json -output "$FIXTURES_DIR/nikto/output.json" \
  -maxtime 60s -nointeractive 2>/dev/null || echo "⚠ Nikto capture failed"

echo "=== Capturing WhatWeb output ==="
whatweb "$TARGET" --log-json "$FIXTURES_DIR/whatweb/output.json" -q 2>/dev/null || echo "⚠ WhatWeb capture failed"

echo "=== Skipping testssl (HTTP target) ==="
echo '[{"id":"service","severity":"OK","finding":"HTTP on port 3000"}]' > "$FIXTURES_DIR/testssl/output.json"

echo ""
echo "═══════════════════════════════════════════════"
echo "  Fixtures captured in $FIXTURES_DIR"
echo "  Review, trim if needed, then git add + commit."
echo "═══════════════════════════════════════════════"
