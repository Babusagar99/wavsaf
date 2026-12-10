"""Orchestrator — runs the full scan pipeline.

Loads a profile, checks the guard, runs recon, then selected engines
in parallel with asyncio (configurable max concurrency), then
normalise → correlate → verify → score → store.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from wavsaf.adapters.nikto import NiktoAdapter
from wavsaf.adapters.nuclei import NucleiAdapter
from wavsaf.adapters.wapiti import WapitiAdapter
from wavsaf.adapters.zap import ZapAdapter
from wavsaf.analysis.correlate import correlate_findings
from wavsaf.analysis.normalise import normalise_findings
from wavsaf.analysis.owasp_map import map_cwe_to_owasp
from wavsaf.analysis.score import score_findings
from wavsaf.analysis.verify import verify_findings
from wavsaf.guard import TargetGuard
from wavsaf.models import EngineRun, EngineRunStatus, Finding, Scan

if TYPE_CHECKING:
    from collections.abc import Callable

    from wavsaf.adapters.base import EngineAdapter

logger = logging.getLogger(__name__)

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"

_ADAPTER_REGISTRY: dict[str, type[EngineAdapter]] = {
    "zap": ZapAdapter,
    "nuclei": NucleiAdapter,
    "wapiti": WapitiAdapter,
    "nikto": NiktoAdapter,
}


def load_profile(name: str) -> dict[str, object]:
    """Load a scan profile from config/profiles/<name>.yaml."""
    path = _CONFIG_DIR / "profiles" / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Profile not found: {path}")
    with open(path) as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        return {}
    return data


async def run_scan(
    target: str,
    profile_name: str = "full",
    engine_names: list[str] | None = None,
    verify: bool = True,
    max_concurrency: int = 2,
    progress_callback: Callable[[str], None] | None = None,
    scan_id: str | None = None,
) -> Scan:
    """Execute a complete scan pipeline.

    Parameters
    ----------
    target:
        URL to scan (must be on the allow-list).
    profile_name:
        Name of the scan profile (quick, full, api).
    engine_names:
        Optional subset of engines to run.  Defaults to profile's list.
    verify:
        Whether to run the verification step.
    max_concurrency:
        Max number of engines running simultaneously.
    progress_callback:
        Optional callable receiving a human-readable progress message.
    scan_id:
        Optional pre-allocated scan ID (used by the dashboard to poll status).
    """

    def _progress(message: str) -> None:
        logger.info(message)
        if progress_callback is not None:
            progress_callback(message)

    guard = TargetGuard()
    guard.check(target)

    profile = load_profile(profile_name)
    raw_engines = profile.get("engines", [])
    engines_list = list(raw_engines) if isinstance(raw_engines, list) else []
    engines_to_run = engine_names or [str(e) for e in engines_list]

    raw_rl = profile.get("rate_limit", {})
    rate_limit_dict = raw_rl if isinstance(raw_rl, dict) else {}
    rate_limit = int(rate_limit_dict.get("requests_per_second", 10))

    raw_to = profile.get("timeouts", {})
    timeout_dict = raw_to if isinstance(raw_to, dict) else {}
    engine_timeout = int(timeout_dict.get("engine_timeout_seconds", 1800))

    scan = Scan(id=scan_id, target=target, profile=profile_name) if scan_id else Scan(
        target=target, profile=profile_name,
    )
    runs_dir = Path("runs") / scan.id / "raw"
    runs_dir.mkdir(parents=True, exist_ok=True)
    _progress(f"Scan {scan.id} started against {target} (profile={profile_name})")
    _progress("Recon: fingerprinting with WhatWeb / testssl.sh")

    # Run recon
    recon_data: dict[str, object] = {}
    try:
        from wavsaf.recon.whatweb import run_whatweb
        ww_recon, ww_findings = await run_whatweb(
            target, runs_dir / "whatweb", guard
        )
        recon_data.update(ww_recon)
        scan.findings.extend(ww_findings)
    except Exception as exc:  # noqa: BLE001
        logger.warning("WhatWeb recon failed: %s", exc)

    try:
        from wavsaf.recon.testssl import run_testssl
        ts_recon, ts_findings = await run_testssl(
            target, runs_dir / "testssl", guard
        )
        recon_data.update(ts_recon)
        scan.findings.extend(ts_findings)
    except Exception as exc:  # noqa: BLE001
        logger.warning("testssl recon failed: %s", exc)

    scan.recon = recon_data

    # Run engines with concurrency limit
    semaphore = asyncio.Semaphore(max_concurrency)

    async def _run_engine(engine_name: str) -> tuple[EngineRun, list[Finding]]:
        adapter_cls = _ADAPTER_REGISTRY.get(engine_name)
        if not adapter_cls:
            logger.warning("Unknown engine: %s", engine_name)
            return (
                EngineRun(
                    engine=engine_name,
                    status=EngineRunStatus.SKIPPED,
                    error_message=f"Unknown engine: {engine_name}",
                ),
                [],
            )

        adapter = adapter_cls(guard=guard)
        engine_run = EngineRun(
            engine=engine_name, scan_id=scan.id, started=datetime.now(UTC)
        )

        async with semaphore:
            try:
                engine_run.status = EngineRunStatus.RUNNING
                _progress(f"[{engine_name}] started")
                version = await adapter.version()
                engine_run.version = version

                out_dir = runs_dir / engine_name
                findings = await adapter.run(
                    target=target,
                    scan_id=scan.id,
                    out_dir=out_dir,
                    rate_limit=rate_limit,
                    timeout=engine_timeout,
                )

                engine_run.status = EngineRunStatus.COMPLETED
                engine_run.finding_count = len(findings)
                _progress(f"[{engine_name}] completed: {len(findings)} findings")
                return engine_run, findings

            except Exception as exc:  # noqa: BLE001
                engine_run.status = EngineRunStatus.FAILED
                engine_run.error_message = str(exc)[:500]
                logger.error("[%s] Failed: %s", engine_name, exc)
                _progress(f"[{engine_name}] FAILED: {str(exc)[:200]}")
                return engine_run, []

            finally:
                engine_run.finished = datetime.now(UTC)

    # Run engines in parallel
    _progress(f"Engines: launching {', '.join(engines_to_run)} (max {max_concurrency} parallel)")
    tasks = [_run_engine(name) for name in engines_to_run]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    for result in results:
        if isinstance(result, BaseException):
            logger.error("Engine task failed: %s", result)
            continue
        engine_run, findings = result
        scan.engine_runs.append(engine_run)
        scan.findings.extend(findings)

    # Pipeline: normalise → correlate → (verify) → map OWASP → score
    _progress(f"Analysis: normalising and correlating {len(scan.findings)} raw findings")
    normalised = normalise_findings(list(scan.findings))
    scan.findings = [f for f in normalised if isinstance(f, Finding)]
    scan.findings = correlate_findings(scan.findings)
    _progress(f"Correlation: {len(scan.findings)} unique findings after deduplication")

    if verify:
        _progress("Verification: re-testing SQLi/XSS candidates (sqlmap / dalfox)")
        verify_dir = Path("runs") / scan.id
        scan.findings = await verify_findings(
            scan.findings, scan.id, verify_dir, guard
        )

    # Map OWASP categories
    for f in scan.findings:
        f.owasp_2025 = map_cwe_to_owasp(f.cwe_id)

    _progress("Scoring: CVSS 4.0 + OWASP Top 10:2025 mapping")
    scan.findings = score_findings(scan.findings)

    scan.finished = datetime.now(UTC)

    # Store results
    try:
        from wavsaf.storage.db import get_session_factory, init_db
        init_db()
        session_factory = get_session_factory()
        with session_factory() as session:
            from wavsaf.storage.repository import ScanRepository
            repo = ScanRepository(session)
            repo.save_scan(scan)
        _progress(f"Saved scan {scan.id} with {len(scan.findings)} findings")
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to store scan: %s", exc)
        _progress(f"Failed to store scan: {exc}")

    return scan
