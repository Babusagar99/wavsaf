# WAVSAF - Web Application Vulnerability Scanning and Assessment Framework
MSc dissertation project. Read this file fully before every task.

## Purpose
A Python framework that orchestrates several open-source scanners against a LOCAL, deliberately
vulnerable web application, normalises their output into one schema, correlates and deduplicates
findings, re-checks selected findings with a verification step to reduce false positives, scores
them with CVSS 4.0, maps them to OWASP Top 10:2025 and CWE, stores results, and presents them
through a CLI, HTML/PDF/JSON reports and a local web dashboard.

## Research questions the code must support
- RQ1: Does correlating multiple engines improve recall over the best single engine?
- RQ2: Does automated verification reduce false positives without losing true positives?
- RQ3: Which OWASP Top 10:2025 categories are poorly covered by automated DAST?
So every finding must record which engine(s) reported it and its verification outcome, and the
framework must be able to run any single engine alone for comparison.

## Two-machine workflow (both ARM64)
- DEVELOPMENT: Apple Silicon Mac (macOS, arm64) with Google Antigravity. Python 3.12+ from
  Homebrew (/opt/homebrew). Code is written and unit tests run here. No scanners, no targets,
  no Docker needed, no scan traffic on the Mac.
- RUNTIME: Kali Linux ARM64 (aarch64) VM running on the same Mac (UTM or VMware Fusion). The repo is
  cloned from GitHub; scanners, targets, integration tests, real scans, dashboard and experiments
  run here.
- Sync: private GitHub repo. Commit and push after every phase; on Kali `git pull` then re-run
  scripts/setup_kali.sh if dependencies changed.
- Every phase has MAC checks (unit tests, lint, type checks - you run these) and KALI checks
  (integration and live behaviour - you give me the commands, I run them and paste results).

## Runtime environment (Kali ARM64)
- Architecture is arm64/aarch64. Every apt package, binary, Python wheel and Docker image must
  support linux/arm64. Never download or reference amd64/x86_64 binaries.
- If an apt package has no arm64 candidate, install the tool's official arm64 release (or
  `go install` for Go tools such as nuclei and dalfox) and record the path in config/tools.yaml.
- If a Docker image has no linux/arm64 variant, build it locally from its official Dockerfile.
  Use `--platform linux/amd64` emulation only as a last resort, and ask me first (it is slow).
- The VM has limited memory (about 8 GB): make ZAP's Java heap configurable (default -Xmx2g) and
  avoid running all targets and engines at full concurrency by default.
- Python >= 3.12 in a venv at .venv (Kali's Python version may be newer than the Mac's; support both).
- Scanners: zaproxy, nuclei (>= 3.8.0), wapiti, nikto, whatweb, testssl.sh, sqlmap, dalfox.
  Check each with its version command; never assume.
- Test targets run in Docker, published ONLY on 127.0.0.1:
  Juice Shop 127.0.0.1:3000, DVWA 127.0.0.1:4280, WebGoat 127.0.0.1:8080.
- ZAP runs natively as a daemon on 127.0.0.1:8090 with an API key read from the environment.

## Hard safety rules (never relax these)
1. wavsaf/guard.py loads config/allowlist.yaml. Every component that sends traffic calls the guard
   first; any host/port not on the list raises an error and the scan stops. Default allow-list:
   127.0.0.1 and localhost only.
2. No exploitation: detection and proof-of-detection only. The verification step must never use
   data-extraction, file-read/write, shell or OS-access options of any tool.
3. Rate-limit all engines (configurable, sensible defaults) and set timeouts.
4. Never hard-code secrets; use environment variables or a .env file excluded by .gitignore.
5. The dashboard binds to 127.0.0.1 only.
6. No scanning from the development Mac.

## Architecture (keep this structure)
wavsaf/
  pyproject.toml, README.md, AGENTS.md, .env.example, .gitignore, docker-compose.targets.yml
  scripts/setup_kali.sh, scripts/capture_fixtures.sh, scripts/start_zap.sh
  config/allowlist.yaml, config/tools.yaml, config/profiles/{quick,full,api}.yaml,
  config/owasp2025_cwe.yaml
  wavsaf/
    cli.py            (Typer)
    orchestrator.py   (async, runs engines in parallel, tracks progress)
    guard.py
    models.py         (pydantic: Scan, Finding, EngineRun)
    tools.py          (locates binaries via config/tools.yaml or PATH, checks versions)
    recon/            (whatweb.py, testssl.py)
    adapters/         (base.py, zap.py, nuclei.py, wapiti.py, nikto.py)
    analysis/         (normalise.py, owasp_map.py, correlate.py, verify.py, score.py)
    storage/          (db.py, repository.py - SQLAlchemy 2.x, SQLite default)
    reporting/        (render.py, templates/ - Jinja2, WeasyPrint for PDF)
    dashboard/        (app.py - FastAPI, templates/, static/)
  eval/               (ground_truth/*.yaml, run_experiments.py, metrics.py, charts.py)
  tests/              (unit + integration; fixtures/ holds real sample tool outputs from Kali)

## Unified Finding schema (pydantic)
id, scan_id, title, vuln_class, description, url, method, parameter, evidence (short text),
cwe_id, owasp_2025 (e.g. "A05" or "Unmapped"), engines (list[str]), engine_refs (tool rule IDs),
confidence (low/medium/high), verification ("verified" | "suppressed" | "not_applicable" |
"needs_review"), cvss_vector, cvss_score, severity (critical/high/medium/low/info),
remediation, first_seen, last_seen.
Adapters return list[Finding]; raw tool output is saved to runs/<scan_id>/raw/ but never passed
downstream.

## Engineering standards
- Type hints everywhere; ruff + mypy clean; pytest for every module.
- Cross-platform Python (macOS arm64 and Linux aarch64): pathlib for paths, no hard-coded
  /usr/bin, /opt/homebrew or /home paths, no OS-specific commands inside the Python code. Tool
  paths come from config/tools.yaml, falling back to PATH.
- Only use Python dependencies that publish arm64 wheels for both macOS and Linux (or are pure
  Python). If one would need compiling from source, tell me before adding it.
- Unit tests use saved tool-output fixtures, so they run on the Mac without scanners or targets.
- Integration tests are marked @pytest.mark.integration and skipped automatically when scanners
  or targets are unavailable (i.e. on the Mac).
- Pin dependency versions in pyproject.toml; requires-python >= 3.12.
- .gitignore must exclude: .venv/, .env, runs/, *.db, __pycache__/, .mypy_cache/, .ruff_cache/,
  reports output, .DS_Store.
- Log with the logging module, not print. Small, focused commits. Update README.md every phase.
- Never guess a tool's output format. Parsers are built only from real outputs captured on Kali.
- Ask me before adding a dependency not listed in this file, or changing the architecture.
