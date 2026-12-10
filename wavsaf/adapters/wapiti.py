"""Wapiti adapter — runs the Wapiti CLI with JSON output."""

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

_WAPITI_LEVEL_MAP: dict[int, Severity] = {
    1: Severity.HIGH,
    2: Severity.CRITICAL,
    3: Severity.MEDIUM,
    4: Severity.LOW,
}


class WapitiAdapter(EngineAdapter):
    """Wapiti web vulnerability scanner adapter."""

    @property
    def name(self) -> str:
        return "wapiti"

    async def version(self) -> str:
        binary = shutil.which("wapiti")
        if not binary:
            return "not found"
        proc = await asyncio.create_subprocess_exec(
            binary, "--version",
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

        binary = shutil.which("wapiti")
        if not binary:
            raise FileNotFoundError("wapiti binary not found on PATH")

        out_dir.mkdir(parents=True, exist_ok=True)
        output_file = out_dir / "wapiti_output.json"

        cmd = [
            binary,
            "-u", target,
            "-f", "json",
            "-o", str(output_file),
            "--max-links-per-page", "50",
            "--max-scan-time", str(timeout),
        ]

        logger.info("[wapiti] Running: %s", " ".join(cmd))
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=timeout + 60)
        except TimeoutError:
            proc.kill()
            logger.warning("[wapiti] Timed out")

        if not output_file.exists():
            return []

        return parse_wapiti_json(output_file.read_text(), scan_id, target)


def parse_wapiti_json(
    text: str, scan_id: str = "", target: str = ""
) -> list[Finding]:
    """Parse Wapiti JSON report into Finding objects."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        logger.error("[wapiti] Invalid JSON output")
        return []

    vulns = data.get("vulnerabilities", {})
    findings: list[Finding] = []

    for vuln_category, items in vulns.items():
        if not isinstance(items, list):
            continue
        for item in items:
            cwe_raw = item.get("cwe")
            cwe_id = int(cwe_raw) if cwe_raw and str(cwe_raw).isdigit() else None

            level = item.get("level", 3)
            path = str(item.get("path", ""))
            url = f"{target.rstrip('/')}{path}" if path and target else path

            level_int = (
                int(level)
                if isinstance(level, (int, str)) and str(level).isdigit()
                else 3
            )

            findings.append(
                Finding(
                    scan_id=scan_id,
                    title=vuln_category,
                    vuln_class=_vuln_class_from_wapiti(vuln_category),
                    description=str(item.get("info", "")),
                    url=url,
                    method=str(item.get("method", "")),
                    parameter=str(item.get("parameter", "")),
                    cwe_id=cwe_id,
                    engines=["wapiti"],
                    engine_refs=item.get("wstg", []),
                    confidence=Confidence.MEDIUM,
                    severity=_WAPITI_LEVEL_MAP.get(
                        level_int, Severity.MEDIUM,
                    ),
                )
            )
    return findings


def _vuln_class_from_wapiti(category: str) -> str:
    """Map Wapiti vulnerability category names to our vuln classes."""
    cat = category.lower()
    if "sql" in cat:
        return "sqli"
    if "cross site scripting" in cat or "xss" in cat:
        return "xss"
    if "command" in cat:
        return "command_injection"
    if "redirect" in cat:
        return "open_redirect"
    if "file" in cat or "inclusion" in cat:
        return "path_traversal"
    if "csrf" in cat:
        return "csrf"
    if "csp" in cat or "security" in cat or "content" in cat:
        return "header_missing"
    if "ssrf" in cat:
        return "ssrf"
    return "other"
