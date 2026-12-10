"""Nuclei adapter — runs the Nuclei CLI with JSONL output."""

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

_NUCLEI_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class NucleiAdapter(EngineAdapter):
    """Nuclei DAST scanner adapter."""

    @property
    def name(self) -> str:
        return "nuclei"

    async def version(self) -> str:
        binary = shutil.which("nuclei")
        if not binary:
            return "not found"
        proc = await asyncio.create_subprocess_exec(
            binary, "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        import re
        match = re.search(r"v?(\d+\.\d+\.\d+)", stdout.decode() + stderr.decode())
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

        binary = shutil.which("nuclei")
        if not binary:
            raise FileNotFoundError("nuclei binary not found on PATH")

        out_dir.mkdir(parents=True, exist_ok=True)
        output_file = out_dir / "nuclei_output.jsonl"

        cmd = [
            binary,
            "-target", target,
            "-jsonl",
            "-output", str(output_file),
            "-rate-limit", str(rate_limit),
            "-timeout", "10",
            "-no-color",
            "-silent",
        ]

        logger.info("[nuclei] Running: %s", " ".join(cmd))
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            if proc.returncode and proc.returncode not in (0, 1):
                logger.warning(
                    "[nuclei] Non-zero exit: %d — %s",
                    proc.returncode, stderr.decode()[:500],
                )
        except TimeoutError:
            proc.kill()
            logger.warning("[nuclei] Timed out after %ds", timeout)

        if not output_file.exists():
            return []

        return parse_nuclei_jsonl(output_file.read_text(), scan_id)


def parse_nuclei_jsonl(text: str, scan_id: str = "") -> list[Finding]:
    """Parse Nuclei JSONL output into Finding objects."""
    findings: list[Finding] = []
    for line in text.strip().splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("[nuclei] Skipping malformed JSONL line")
            continue

        info = obj.get("info", {})
        classification = info.get("classification", {})
        severity_str = str(info.get("severity", "info")).lower()
        template_id = str(obj.get("template-id", ""))

        cwe_ids = classification.get("cwe-id", [])
        cwe_id = None
        if cwe_ids:
            raw = str(cwe_ids[0])
            raw = raw.replace("CWE-", "").strip()
            if raw.isdigit():
                cwe_id = int(raw)

        findings.append(
            Finding(
                scan_id=scan_id,
                title=str(info.get("name", template_id)),
                vuln_class=_vuln_class_from_nuclei(template_id, info.get("tags", [])),
                description=str(info.get("description", "")),
                url=str(obj.get("matched-at", obj.get("host", ""))),
                method="GET",
                evidence=str(obj.get("extracted-results", ""))[:500],
                cwe_id=cwe_id,
                engines=["nuclei"],
                engine_refs=[template_id],
                confidence=Confidence.MEDIUM,
                severity=_NUCLEI_SEVERITY_MAP.get(severity_str, Severity.INFO),
            )
        )
    return findings


def _vuln_class_from_nuclei(template_id: str, tags: list[str] | object) -> str:
    """Infer vuln class from nuclei template ID and tags."""
    tid = template_id.lower()
    tag_set = set()
    if isinstance(tags, list):
        tag_set = {str(t).lower() for t in tags}

    if "sqli" in tid or "sql-injection" in tid or "sqli" in tag_set:
        return "sqli"
    if "xss" in tid or "xss" in tag_set:
        return "xss"
    if "ssrf" in tid or "ssrf" in tag_set:
        return "ssrf"
    if "lfi" in tid or "rfi" in tid or "traversal" in tid:
        return "path_traversal"
    if "csp" in tid or "header" in tid or "misconfig" in tag_set:
        return "header_missing"
    if "command" in tid or "rce" in tid:
        return "command_injection"
    if "redirect" in tid:
        return "open_redirect"
    return "other"
