"""Nikto adapter — runs the Nikto CLI with JSON output."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from typing import TYPE_CHECKING

from wavsaf.adapters.base import EngineAdapter
from wavsaf.models import Confidence, Finding, Severity

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class NiktoAdapter(EngineAdapter):
    """Nikto web server scanner adapter."""

    @property
    def name(self) -> str:
        return "nikto"

    async def version(self) -> str:
        binary = shutil.which("nikto")
        if not binary:
            return "not found"
        proc = await asyncio.create_subprocess_exec(
            binary, "-Version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        import re
        match = re.search(r"(\d+\.\d+\.\d+)", stdout.decode() + stderr.decode())
        return match.group(1) if match else "unknown"

    async def run(
        self,
        target: str,
        scan_id: str,
        out_dir: Path,
        *,
        rate_limit: int = 10,
        timeout: int = 1800,
        extra: dict[str, object] | None = None,
    ) -> list[Finding]:
        self._check_target(target)

        binary = shutil.which("nikto")
        if not binary:
            raise FileNotFoundError("nikto binary not found on PATH")

        out_dir.mkdir(parents=True, exist_ok=True)
        output_file = out_dir / "nikto_output.json"

        from urllib.parse import urlparse
        parsed = urlparse(target)
        host = parsed.hostname or "127.0.0.1"
        port = str(parsed.port or 80)

        cmd = [
            binary,
            "-h", host,
            "-p", port,
            "-Format", "json",
            "-output", str(output_file),
            "-maxtime", f"{timeout}s",
            "-nointeractive",
        ]

        logger.info("[nikto] Running: %s", " ".join(cmd))
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=timeout + 60)
        except TimeoutError:
            proc.kill()
            logger.warning("[nikto] Timed out")

        if not output_file.exists():
            return []

        return parse_nikto_json(output_file.read_text(), scan_id, target)


def parse_nikto_json(
    text: str, scan_id: str = "", target: str = ""
) -> list[Finding]:
    """Parse Nikto JSON output into Finding objects.

    Nikto JSON format varies by version:
    - Older: ``{"vulnerabilities": [...]}``
    - Newer / real output: ``[{"host": ..., "vulnerabilities": [...]}]``
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        logger.error("[nikto] Invalid JSON output")
        return []

    # Normalise: real Nikto wraps everything in a list of host objects
    vulns: list[dict[str, object]] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                host_vulns = item.get("vulnerabilities", [])
                if isinstance(host_vulns, list):
                    vulns.extend(host_vulns)
    elif isinstance(data, dict):
        raw = data.get("vulnerabilities", [])
        if isinstance(raw, list):
            vulns = raw

    findings: list[Finding] = []

    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vuln_url = str(vuln.get("url", "/"))
        if not vuln_url.startswith("http"):
            vuln_url = f"{target.rstrip('/')}{vuln_url}"

        msg = str(vuln.get("msg", ""))
        nikto_id = str(vuln.get("id", ""))

        findings.append(
            Finding(
                scan_id=scan_id,
                title=msg[:120],
                vuln_class=_vuln_class_from_nikto(msg),
                description=msg,
                url=vuln_url,
                method=str(vuln.get("method", "GET")),
                engines=["nikto"],
                engine_refs=[nikto_id],
                confidence=Confidence.LOW,
                severity=_severity_from_nikto(msg, nikto_id),
            )
        )
    return findings


def _vuln_class_from_nikto(msg: str) -> str:
    """Infer vuln class from Nikto message text."""
    m = msg.lower()
    if "x-frame" in m or "x-content-type" in m or "header" in m:
        return "header_missing"
    if "ssl" in m or "tls" in m:
        return "tls_weak"
    if "api" in m or "directory" in m or "indexing" in m:
        return "info_disclosure"
    if "clickjack" in m:
        return "header_missing"
    return "other"


def _severity_from_nikto(msg: str, nikto_id: str) -> Severity:
    """Infer severity from Nikto message (Nikto doesn't give severity)."""
    m = msg.lower()
    if "sql" in m or "injection" in m or "rce" in m:
        return Severity.HIGH
    if "xss" in m:
        return Severity.MEDIUM
    if "header" in m or "missing" in m:
        return Severity.LOW
    return Severity.INFO
