"""FastAPI web dashboard — served on 127.0.0.1:8000 only.

Server-rendered Jinja2 templates with Chart.js for visualisation.

Scans launched from the browser run in a background thread (with their own
event loop) so the dashboard stays responsive; progress is tracked in an
in-memory job registry and polled by the UI via ``/api/scan/{id}/status``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from wavsaf.guard import TargetGuard, TargetNotAllowedError
from wavsaf.models import Scan, Severity, Verification
from wavsaf.storage.db import get_session_factory, init_db
from wavsaf.storage.repository import ScanRepository

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

_DASHBOARD_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _DASHBOARD_DIR / "templates"
_STATIC_DIR = _DASHBOARD_DIR / "static"

# Engines that have adapters (recon tools always run automatically).
KNOWN_ENGINES: tuple[str, ...] = ("zap", "nuclei", "wapiti", "nikto")
KNOWN_PROFILES: tuple[str, ...] = ("quick", "full", "api")
LAB_TARGETS: tuple[tuple[str, str], ...] = (
    ("OWASP Juice Shop", "http://127.0.0.1:3000"),
    ("DVWA", "http://127.0.0.1:4280"),
    ("OWASP WebGoat", "http://127.0.0.1:8080"),
)
OWASP_CODES: tuple[str, ...] = tuple(f"A{i:02d}" for i in range(1, 11))
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

app = FastAPI(title="WAVSAF Dashboard")

if _STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

# ── Background job registry ──────────────────────────────────────────

_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def _job_update(job_id: str, **fields: Any) -> None:
    with _JOBS_LOCK:
        _JOBS.setdefault(job_id, {}).update(fields)


def _job_log(job_id: str, message: str) -> None:
    stamp = datetime.now(UTC).strftime("%H:%M:%S")
    with _JOBS_LOCK:
        job = _JOBS.setdefault(job_id, {"logs": []})
        job.setdefault("logs", []).append(f"[{stamp}] {message}")
        job["current_step"] = message


def _scan_worker(
    job_id: str,
    target: str,
    profile: str,
    engines: list[str] | None,
    verify: bool,
) -> None:
    """Run a scan in its own thread + event loop and record the outcome."""
    from wavsaf.orchestrator import run_scan

    try:
        scan = asyncio.run(
            run_scan(
                target=target,
                profile_name=profile,
                engine_names=engines,
                verify=verify,
                progress_callback=lambda msg: _job_log(job_id, msg),
                scan_id=job_id,
            )
        )
        _job_update(job_id, status="completed", finding_count=len(scan.findings))
        _job_log(job_id, "Scan completed")
    except Exception as exc:  # noqa: BLE001
        logger.exception("Dashboard scan %s failed", job_id)
        _job_update(job_id, status="failed", error=str(exc)[:500])
        _job_log(job_id, f"FAILED: {exc}")


# ── Helpers ──────────────────────────────────────────────────────────


@contextmanager
def _repo() -> Iterator[ScanRepository]:
    """Yield a repository bound to a session that is always closed."""
    init_db()
    session = get_session_factory()()
    try:
        yield ScanRepository(session)
    finally:
        session.close()


def _render(request: Request, name: str, ctx: dict[str, Any]) -> HTMLResponse:
    ctx["request"] = request
    return templates.TemplateResponse(request=request, name=name, context=ctx)


def _allowed_targets() -> list[dict[str, str]]:
    """Lab targets that pass the safety guard."""
    guard = TargetGuard()
    allowed: list[dict[str, str]] = []
    for label, url in LAB_TARGETS:
        try:
            guard.check(url)
        except Exception:  # noqa: BLE001
            continue
        allowed.append({"label": label, "url": url})
    return allowed


def _load_all_scans() -> list[Scan]:
    """Load every stored scan with its findings, newest first."""
    with _repo() as repo:
        ids = [s.id for s in repo.list_scans()]
        scans = [repo.get_scan(i) for i in ids]
    return [s for s in scans if s is not None]


def _scan_summary(scan: Scan) -> dict[str, Any]:
    sev = scan.severity_counts
    verified = sum(1 for f in scan.findings if f.verification == Verification.VERIFIED)
    duration = ""
    if scan.started and scan.finished:
        secs = int((scan.finished - scan.started).total_seconds())
        duration = f"{secs // 60}m {secs % 60:02d}s"
    return {
        "id": scan.id,
        "target": scan.target,
        "profile": scan.profile,
        "started": scan.started.strftime("%Y-%m-%d %H:%M") if scan.started else "—",
        "duration": duration or "—",
        "findings": len(scan.findings),
        "sev": {k: sev.get(k, 0) for k in SEVERITY_ORDER},
        "verified": verified,
        "engines": [r.engine for r in scan.engine_runs],
    }


def _aggregate(scans: list[Scan]) -> dict[str, Any]:
    """KPIs and chart data across the latest scan of each target."""
    latest: dict[str, Scan] = {}
    for s in scans:  # newest first
        latest.setdefault(s.target, s)
    findings = [f for s in latest.values() for f in s.findings]

    severity = Counter(f.severity.value for f in findings)
    verification = Counter(f.verification.value for f in findings)
    owasp = Counter(f.owasp_2025 for f in findings)

    engine_total: Counter[str] = Counter()
    engine_unique: Counter[str] = Counter()
    for f in findings:
        for e in f.engines:
            engine_total[e] += 1
            if len(f.engines) == 1:
                engine_unique[e] += 1
    multi_engine = sum(1 for f in findings if len(f.engines) > 1)

    chronological = list(reversed(scans))[-20:]
    timeline = {
        "labels": [
            (s.started.strftime("%m-%d %H:%M") if s.started else s.id) for s in chronological
        ],
        "total": [len(s.findings) for s in chronological],
        "critical_high": [
            sum(1 for f in s.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
            for s in chronological
        ],
    }

    total = len(findings)
    return {
        "kpis": {
            "total_findings": total,
            "critical_high": severity["critical"] + severity["high"],
            "verified": verification["verified"],
            "verified_pct": round(verification["verified"] / total * 100, 1) if total else 0.0,
            "suppressed": verification["suppressed"],
            "multi_engine": multi_engine,
            "scans": len(scans),
            "targets": len(latest),
        },
        "charts": {
            "timeline": timeline,
            "severity": {k: severity.get(k, 0) for k in SEVERITY_ORDER},
            "verification": dict(verification),
            "owasp": {code: owasp.get(code, 0) for code in (*OWASP_CODES, "Unmapped")},
            "engines": {
                e: {"total": engine_total[e], "unique": engine_unique[e]}
                for e in sorted(engine_total)
            },
        },
    }


# ── Pages ────────────────────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def overview(request: Request) -> HTMLResponse:
    """Dashboard overview page."""
    try:
        scans = _load_all_scans()
    except Exception:  # noqa: BLE001
        logger.exception("Could not load scans")
        scans = []
    agg = _aggregate(scans)
    with _JOBS_LOCK:
        running = [
            {"id": jid, **{k: v for k, v in job.items() if k != "logs"}}
            for jid, job in _JOBS.items()
            if job.get("status") == "running"
        ]
    return _render(request, "overview.html", {
        "scans": [_scan_summary(s) for s in scans],
        "kpis": agg["kpis"],
        "charts_json": json.dumps(agg["charts"]),
        "running_jobs": running,
    })


@app.get("/scan/new", response_class=HTMLResponse)
async def start_scan_page(request: Request) -> HTMLResponse:
    """Start-scan form.  Declared before ``/scan/{scan_id}`` so it matches first."""
    from wavsaf.tools import check_all_tools

    tools = check_all_tools()
    return _render(request, "start_scan.html", {
        "scanners_available": any(t.found for t in tools),
        "tools": tools,
        "allowed_targets": _allowed_targets(),
        "engines": KNOWN_ENGINES,
        "profiles": KNOWN_PROFILES,
    })


@app.get("/start-scan")
async def start_scan_legacy() -> RedirectResponse:
    return RedirectResponse("/scan/new")


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: str) -> HTMLResponse:
    """Scan detail page (or live progress page if the scan is still running)."""
    with _repo() as repo:
        scan = repo.get_scan(scan_id)
    if not scan:
        with _JOBS_LOCK:
            job = dict(_JOBS.get(scan_id, {}))
        if job:
            return _render(request, "scan_running.html", {"scan_id": scan_id, "job": job})
        return _render(request, "not_found.html", {
            "what": "Scan", "ident": scan_id,
        })

    owasp_data: dict[str, int] = {}
    engine_data: dict[str, dict[str, int]] = {}
    for f in scan.findings:
        owasp_data[f.owasp_2025] = owasp_data.get(f.owasp_2025, 0) + 1
        for e in f.engines:
            engine_data.setdefault(e, {"total": 0, "unique": 0})
            engine_data[e]["total"] += 1
            if len(f.engines) == 1:
                engine_data[e]["unique"] += 1

    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings = sorted(scan.findings, key=lambda f: (order[f.severity.value], -f.cvss_score))
    return _render(request, "scan_detail.html", {
        "scan": scan,
        "findings": findings,
        "severity_data": json.dumps(scan.severity_counts),
        "owasp_data": json.dumps(owasp_data),
        "engine_data": json.dumps(engine_data),
    })


@app.get("/finding/{scan_id}/{finding_id}", response_class=HTMLResponse)
async def finding_detail(request: Request, scan_id: str, finding_id: str) -> HTMLResponse:
    """Finding detail page."""
    with _repo() as repo:
        scan = repo.get_scan(scan_id)
    finding = next((f for f in scan.findings if f.id == finding_id), None) if scan else None
    if not scan or not finding:
        return _render(request, "not_found.html", {"what": "Finding", "ident": finding_id})
    return _render(request, "finding_detail.html", {"scan": scan, "finding": finding})


@app.get("/compare", response_class=HTMLResponse)
async def compare_page(
    request: Request, scan_a: str = "", scan_b: str = "",
) -> HTMLResponse:
    """Compare two scans selected via query parameters."""
    with _repo() as repo:
        all_scans = repo.list_scans()
        ctx: dict[str, Any] = {"all_scans": all_scans, "scan_a": None, "scan_b": None}
        if scan_a and scan_b:
            diff = repo.diff_scans(scan_a, scan_b)
            ctx.update({
                "scan_a": repo.get_scan(scan_a),
                "scan_b": repo.get_scan(scan_b),
                "new_findings": diff["new"],
                "fixed_findings": diff["fixed"],
                "recurring_findings": diff["recurring"],
            })
        elif scan_a:
            ctx["scan_a"] = repo.get_scan(scan_a)
    return _render(request, "compare.html", ctx)


@app.get("/compare/{scan_a}/{scan_b}")
async def compare_legacy(scan_a: str, scan_b: str) -> RedirectResponse:
    return RedirectResponse(f"/compare?scan_a={scan_a}&scan_b={scan_b}")


@app.get("/report/{scan_id}/{fmt}", response_model=None)
async def report(scan_id: str, fmt: str) -> Response:
    """Render a report for a stored scan (html, json or pdf)."""
    from wavsaf.reporting.render import render_html, render_json, render_pdf

    with _repo() as repo:
        scan = repo.get_scan(scan_id)
    if not scan:
        return JSONResponse({"detail": "Scan not found"}, status_code=404)
    if fmt == "html":
        return HTMLResponse(render_html(scan))
    if fmt == "json":
        return Response(render_json(scan), media_type="application/json")
    if fmt == "pdf":
        out = Path("reports")
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"report_{scan.id}.pdf"
        try:
            render_pdf(scan, path)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"detail": f"PDF generation failed: {exc}"}, status_code=500)
        return FileResponse(path, media_type="application/pdf", filename=path.name)
    return JSONResponse({"detail": f"Unknown format: {fmt}"}, status_code=400)


# ── JSON API ─────────────────────────────────────────────────────────


@app.post("/api/scan/start")
async def api_start_scan(request: Request) -> JSONResponse:
    """Validate the request, then launch the scan in a background thread."""
    data = await request.json()
    target = str(data.get("target", "")).strip()
    profile = str(data.get("profile", "quick"))
    raw_engines = data.get("engines") or []
    engines = [e for e in raw_engines if e in KNOWN_ENGINES] or None
    do_verify = bool(data.get("verify", True))

    if profile not in KNOWN_PROFILES:
        return JSONResponse({"detail": f"Unknown profile: {profile}"}, status_code=400)
    try:
        TargetGuard().check(target)
    except TargetNotAllowedError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)

    job_id = uuid.uuid4().hex[:12]
    _job_update(
        job_id,
        status="running",
        target=target,
        profile=profile,
        engines=engines or [],
        started=datetime.now(UTC).isoformat(),
        logs=[],
    )
    _job_log(job_id, f"Queued scan of {target} (profile={profile})")
    threading.Thread(
        target=_scan_worker,
        args=(job_id, target, profile, engines, do_verify),
        daemon=True,
        name=f"wavsaf-scan-{job_id}",
    ).start()
    return JSONResponse({"status": "started", "scan_id": job_id})


@app.get("/api/scan/{scan_id}/status")
async def api_scan_status(scan_id: str) -> JSONResponse:
    """Live status of a dashboard-launched scan (or 'completed' if stored)."""
    with _JOBS_LOCK:
        job = _JOBS.get(scan_id)
        snapshot = json.loads(json.dumps(job, default=str)) if job else None
    if snapshot:
        return JSONResponse(snapshot)
    with _repo() as repo:
        if repo.get_scan(scan_id):
            return JSONResponse({"status": "completed", "logs": []})
    return JSONResponse({"detail": "Unknown scan"}, status_code=404)


@app.get("/api/scans")
async def api_list_scans() -> JSONResponse:
    """List all scans as JSON."""
    return JSONResponse([_scan_summary(s) for s in _load_all_scans()])
