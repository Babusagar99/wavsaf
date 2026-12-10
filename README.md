# WAVSAF — Web Application Vulnerability Scanning and Assessment Framework

MSc dissertation project: a Python framework that orchestrates multiple
open-source DAST scanners against local, deliberately vulnerable web
applications, then normalises, correlates, verifies, scores and reports
the findings.

> **Safety & Authorisation Notice:** WAVSAF must **only** be used against local lab targets or systems you own and have explicit written authorisation to test. By default, it targets **only** allow-listed loopback hosts (`127.0.0.1` / `localhost`). The safety guard (`wavsaf/guard.py`) enforces this allow-list before any network traffic is sent, verification runs in detection-only mode without exploitation options, and the web dashboard binds exclusively to `127.0.0.1`.

## Research Questions

| # | Question |
|---|----------|
| RQ1 | Does correlating multiple engines improve recall over the best single engine? |
| RQ2 | Does automated verification reduce false positives without losing true positives? |
| RQ3 | Which OWASP Top 10:2025 categories are poorly covered by automated DAST? |

## Two-Machine Workflow

| Machine | Role | Arch |
|---------|------|------|
| **Mac** (Apple Silicon) | Development: code, unit tests, lint, type checks | arm64 |
| **Kali VM** (UTM/VMware) | Runtime: scanners, targets, integration tests, scans | aarch64 |

Sync via private GitHub repo. Push from Mac, `git pull` on Kali.

## Quick Start — Mac (Development)

```bash
# Python 3.12+ via Homebrew
brew install python@3.14 pango

# Clone and set up
git clone https://github.com/YOUR_USERNAME/WAVSAF.git
cd WAVSAF
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

# Verify
pytest tests/ -v
ruff check wavsaf/ tests/
mypy wavsaf/
wavsaf doctor
```

## Quick Start — Kali (Runtime)

```bash
git clone https://github.com/YOUR_USERNAME/WAVSAF.git
cd WAVSAF
bash scripts/setup_kali.sh   # idempotent, checks arm64
source .venv/bin/activate
wavsaf doctor                # shows tool versions and target reachability
```

### Start Targets and ZAP

```bash
# Start vulnerable targets (Docker)
wavsaf lab up

# Start ZAP daemon
bash scripts/start_zap.sh

# Run a scan
wavsaf scan --target http://127.0.0.1:3000 --profile full

# View results
wavsaf scans list
wavsaf scans show <scan-id>
wavsaf report <scan-id> --format html
wavsaf dashboard              # opens at http://127.0.0.1:8000
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `wavsaf doctor` | Check system readiness (tools, targets, ZAP) |
| `wavsaf lab up/down/status` | Manage Docker lab targets |
| `wavsaf scan --target URL` | Run vulnerability scan |
| `wavsaf scans list` | List stored scans |
| `wavsaf scans show ID` | Show scan details |
| `wavsaf diff ID_A ID_B` | Compare two scans |
| `wavsaf report ID --format html\|pdf\|json` | Generate report |
| `wavsaf dashboard` | Start web dashboard (127.0.0.1:8000) |

## Architecture

```
CLI (Typer)
 └─ Orchestrator (async)
     ├─ Guard (allow-list check)
     ├─ Recon (WhatWeb, testssl.sh)
     ├─ Adapters (ZAP, Nuclei, Wapiti, Nikto)
     │   └─ Each returns list[Finding]
     ├─ Analysis Pipeline
     │   ├─ Normalise (URL canonicalisation)
     │   ├─ Correlate (cross-engine dedup)
     │   ├─ Verify (sqlmap/dalfox re-test)
     │   ├─ OWASP Map (CWE → OWASP 2025)
     │   └─ Score (CVSS 4.0)
     ├─ Storage (SQLAlchemy → SQLite)
     └─ Reporting (HTML/PDF/JSON)
Dashboard (FastAPI, Chart.js) ← reads from storage
Eval (ground truth, precision/recall/F1, charts)
```

## Scanners

| Tool | Type | Install |
|------|------|---------|
| ZAP | DAST (full scan) | apt / daemon on :8090 |
| Nuclei | Template-based | go install |
| Wapiti | DAST | apt |
| Nikto | Web server scanner | apt |
| WhatWeb | Recon / fingerprint | apt |
| testssl.sh | TLS configuration | apt |
| sqlmap | SQLi verification | apt |
| dalfox | XSS verification | go install |

## Test Targets

| Target | URL | Docker Image |
|--------|-----|-------------|
| OWASP Juice Shop | http://127.0.0.1:3000 | bkimminich/juice-shop |
| DVWA | http://127.0.0.1:4280 | vulnerables/web-dvwa |
| WebGoat | http://127.0.0.1:8080 | webgoat/webgoat |

## Testing

```bash
# Unit tests (run on Mac — no scanners needed)
pytest tests/ -v -m "not integration"

# Integration tests (run on Kali with scanners + targets)
pytest tests/ -v -m integration

# Lint + types
ruff check wavsaf/ tests/ eval/
mypy wavsaf/
```

## Evaluation

```bash
# Run experiments (Kali only, targets must be running)
python eval/run_experiments.py

# Generate charts
python -c "from eval.charts import plot_prf_comparison; ..."
```

## Project Structure

```
wavsaf/
├── cli.py              # Typer CLI (all commands)
├── orchestrator.py     # Async scan pipeline
├── guard.py            # Target allow-list enforcement
├── models.py           # Pydantic models (Finding, Scan, EngineRun)
├── tools.py            # Scanner binary discovery
├── lab.py              # Docker Compose lab management
├── adapters/           # Engine adapters (ZAP, Nuclei, Wapiti, Nikto)
├── recon/              # Recon modules (WhatWeb, testssl)
├── analysis/           # Normalise, correlate, verify, OWASP map, score
├── storage/            # SQLAlchemy models + repository
├── reporting/          # HTML/PDF/JSON report generation
└── dashboard/          # FastAPI web dashboard
config/                 # YAML configs (allowlist, tools, profiles, OWASP map)
eval/                   # Experiment runner, metrics, charts, ground truth
tests/                  # Unit tests + fixtures
scripts/                # Kali setup, ZAP start, fixture capture
docs/                   # Architecture documentation
```

## License

WAVSAF itself is released under the [MIT License](LICENSE).

### Third-Party Tools & Bundled Assets

WAVSAF invokes external security scanners as separate processes or via local APIs and does not link to or redistribute their source code. Each integrated tool, bundled asset, and lab target retains its own upstream licence:

| Component | Role | Licence | Upstream |
|---|---|---|---|
| **OWASP ZAP** (`zaproxy`) | DAST scanner | Apache-2.0 | `zaproxy/zaproxy` |
| **Nuclei** | Template-based scanner | MIT | `projectdiscovery/nuclei` |
| **Wapiti** | Black-box web fuzzer | GPL-2.0 | `wapiti-scanner/wapiti` |
| **Nikto** | Web server scanner | GPL-3.0 (source); BSD 2-Clause (LibWhisker); separate DB terms | `sullo/nikto` |
| **WhatWeb** | Technology fingerprinting | GPL-2.0 | `urbanadventurer/WhatWeb` |
| **testssl.sh** | TLS/SSL analysis | GPL-2.0 | `testssl/testssl.sh` |
| **sqlmap** | Detection-only SQLi verification | GPL-2.0 | `sqlmapproject/sqlmap` |
| **dalfox** | Detection-only XSS verification | MIT | `hahwul/dalfox` |
| **Chart.js** (`v4.4.7`, bundled) | Dashboard charts | MIT | `chartjs/Chart.js` |
| **OWASP Juice Shop** (Docker) | Local vulnerable target | MIT | `juice-shop/juice-shop` |
| **DVWA** (Docker) | Local vulnerable target | GPL-3.0 | `digininja/DVWA` |
| **OWASP WebGoat** (Docker) | Local vulnerable target | GPL-2.0 (code) / CC-BY-SA-4.0 (docs) | `WebGoat/WebGoat` |
