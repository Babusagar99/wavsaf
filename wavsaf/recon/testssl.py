"""testssl.sh recon — TLS configuration checking."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from wavsaf.models import Finding, Severity

if TYPE_CHECKING:
    from pathlib import Path

    from wavsaf.guard import TargetGuard

logger = logging.getLogger(__name__)


async def run_testssl(
    target: str,
    out_dir: Path,
    guard: TargetGuard | None = None,
) -> tuple[dict[str, object], list[Finding]]:
    """Run testssl.sh and return (recon_data, findings).

    Skips cleanly for http-only targets.
    """
    if guard:
        guard.check(target)

    parsed = urlparse(target)
    if parsed.scheme != "https":
        logger.info("[testssl] Skipping — target is not HTTPS: %s", target)
        return {"tls": "not applicable (HTTP only)"}, []

    binary = shutil.which("testssl")
    if not binary:
        logger.warning("[testssl] Binary not found — skipping TLS check")
        return {}, []

    out_dir.mkdir(parents=True, exist_ok=True)
    output_file = out_dir / "testssl_output.json"

    host_port = f"{parsed.hostname}:{parsed.port or 443}"
    cmd = [binary, "--jsonfile", str(output_file), "--quiet", host_port]

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.wait_for(proc.communicate(), timeout=120)
    except TimeoutError:
        proc.kill()

    if not output_file.exists():
        return {}, []

    return parse_testssl_json(output_file.read_text(), target)


def parse_testssl_json(
    text: str, target: str = ""
) -> tuple[dict[str, object], list[Finding]]:
    """Parse testssl.sh JSON output into recon data and findings."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        logger.error("[testssl] Invalid JSON output")
        return {}, []

    if not isinstance(data, list):
        data = [data]

    recon: dict[str, object] = {"tls_results": data}
    findings: list[Finding] = []

    severity_map: dict[str, Severity] = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "WARN": Severity.LOW,
        "INFO": Severity.INFO,
        "OK": Severity.INFO,
    }

    for entry in data:
        if not isinstance(entry, dict):
            continue
        sev_str = str(entry.get("severity", "INFO")).upper()
        if sev_str in ("OK", "INFO"):
            continue  # Don't create findings for informational items

        cwe_raw = entry.get("cwe", "")
        cwe_id = None
        if cwe_raw:
            cwe_str = str(cwe_raw).replace("CWE-", "")
            if cwe_str.isdigit():
                cwe_id = int(cwe_str)

        findings.append(
            Finding(
                title=str(entry.get("id", "TLS Issue")),
                vuln_class="tls_weak",
                description=str(entry.get("finding", "")),
                url=target,
                cwe_id=cwe_id,
                engines=["testssl"],
                engine_refs=[str(entry.get("id", ""))],
                severity=severity_map.get(sev_str, Severity.INFO),
                evidence=str(entry.get("finding", ""))[:200],
            )
        )

    return recon, findings
