"""WhatWeb recon — technology fingerprinting."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from typing import TYPE_CHECKING

from wavsaf.models import Finding, Severity

if TYPE_CHECKING:
    from pathlib import Path

    from wavsaf.guard import TargetGuard

logger = logging.getLogger(__name__)


async def run_whatweb(
    target: str,
    out_dir: Path,
    guard: TargetGuard | None = None,
) -> tuple[dict[str, object], list[Finding]]:
    """Run WhatWeb and return (recon_data, info_findings)."""
    if guard:
        guard.check(target)

    binary = shutil.which("whatweb")
    if not binary:
        logger.warning("[whatweb] Binary not found — skipping recon")
        return {}, []

    out_dir.mkdir(parents=True, exist_ok=True)
    output_file = out_dir / "whatweb_output.json"

    cmd = [binary, target, "--log-json", str(output_file), "-q"]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.wait_for(proc.communicate(), timeout=60)
    except TimeoutError:
        proc.kill()

    if not output_file.exists():
        return {}, []

    return parse_whatweb_json(output_file.read_text())


def parse_whatweb_json(text: str) -> tuple[dict[str, object], list[Finding]]:
    """Parse WhatWeb JSON output into recon data and info-level findings."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # WhatWeb sometimes outputs one JSON object per line
        data = []
        for line in text.strip().splitlines():
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    if isinstance(data, dict):
        data = [data]

    recon: dict[str, object] = {}
    findings: list[Finding] = []

    for entry in data:
        if not isinstance(entry, dict):
            continue
        target_url = str(entry.get("target", ""))
        plugins = entry.get("plugins", {})
        if not isinstance(plugins, dict):
            continue

        technologies: list[str] = []
        for plugin_name, plugin_data in plugins.items():
            if isinstance(plugin_data, dict) and "string" in plugin_data:
                values = plugin_data["string"]
                if isinstance(values, list):
                    for v in values:
                        technologies.append(f"{plugin_name}: {v}")
                else:
                    technologies.append(f"{plugin_name}: {values}")
            else:
                technologies.append(plugin_name)

        recon["technologies"] = technologies
        recon["target"] = target_url

        if technologies:
            findings.append(
                Finding(
                    title="Technology Fingerprint",
                    vuln_class="info_disclosure",
                    description=f"Detected: {', '.join(technologies[:10])}",
                    url=target_url,
                    engines=["whatweb"],
                    severity=Severity.INFO,
                    evidence="; ".join(technologies[:5]),
                )
            )

    return recon, findings
