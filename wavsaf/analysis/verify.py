"""Verification step — re-checks selected findings to reduce false positives.

Safety rules (from AGENTS.md):
- Detection and proof-of-detection ONLY.
- The verification step must NEVER use data-extraction, file-read/write,
  shell or OS-access options of any tool.
- The guard is checked before each re-test.

Verification methods:
- SQL injection: sqlmap in non-interactive detection mode (--batch, --level=1,
  --risk=1).  No --dump, --file-read, --file-write, --os-shell, --os-cmd.
- XSS: dalfox with JSON output.
- Other classes: if reported by 2+ engines → raise confidence; else
  verification = "not_applicable".
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from typing import TYPE_CHECKING

from wavsaf.guard import TargetGuard
from wavsaf.models import Confidence, Finding, Verification

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# These sqlmap options MUST NEVER appear in the command line.
# A test asserts this.
FORBIDDEN_SQLMAP_OPTIONS: frozenset[str] = frozenset({
    "--dump", "--dump-all",
    "--file-read", "--file-write", "--file-dest",
    "--os-shell", "--os-cmd", "--os-pwn",
    "--priv-esc", "--reg-read", "--reg-add", "--reg-del",
    "-a", "--all",
})


async def verify_findings(
    findings: list[Finding],
    scan_id: str,
    out_dir: Path,
    guard: TargetGuard | None = None,
) -> list[Finding]:
    """Run verification on each finding and update its ``verification`` field.

    Findings are modified in-place and also returned.
    """
    g = guard or TargetGuard()

    for finding in findings:
        if finding.vuln_class == "sqli":
            await _verify_sqli(finding, scan_id, out_dir, g)
        elif finding.vuln_class == "xss":
            await _verify_xss(finding, scan_id, out_dir, g)
        elif len(finding.engines) >= 2:
            # Reported by multiple engines → raise confidence
            finding.confidence = Confidence.HIGH
            finding.verification = Verification.NOT_APPLICABLE
        else:
            finding.verification = Verification.NOT_APPLICABLE

    return findings


async def _verify_sqli(
    finding: Finding,
    scan_id: str,
    out_dir: Path,
    guard: TargetGuard,
) -> None:
    """Re-test a suspected SQL injection with sqlmap (detection only)."""
    if not finding.url:
        finding.verification = Verification.NOT_APPLICABLE
        return

    guard.check(finding.url)

    binary = shutil.which("sqlmap")
    if not binary:
        logger.warning("[verify] sqlmap not found — marking needs_review")
        finding.verification = Verification.NEEDS_REVIEW
        return

    verify_dir = out_dir / "verify" / "sqlmap"
    verify_dir.mkdir(parents=True, exist_ok=True)

    cmd = _build_sqlmap_cmd(binary, finding, verify_dir)

    # SAFETY CHECK: assert no forbidden options
    cmd_set = set(cmd)
    violations = cmd_set & FORBIDDEN_SQLMAP_OPTIONS
    if violations:
        raise RuntimeError(
            f"SAFETY VIOLATION: sqlmap command contains forbidden options: {violations}"
        )

    logger.info("[verify/sqlmap] Checking: %s param=%s", finding.url, finding.parameter)
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        output = stdout.decode() + stderr.decode()

        if "is vulnerable" in output.lower() or "sqlmap identified" in output.lower():
            finding.verification = Verification.VERIFIED
            finding.confidence = Confidence.HIGH
            logger.info("[verify/sqlmap] VERIFIED: %s", finding.title)
        elif proc.returncode == 0:
            finding.verification = Verification.SUPPRESSED
            logger.info("[verify/sqlmap] SUPPRESSED: %s", finding.title)
        else:
            finding.verification = Verification.NEEDS_REVIEW
    except TimeoutError:
        proc.kill()
        finding.verification = Verification.NEEDS_REVIEW
        logger.warning("[verify/sqlmap] Timed out")


def _build_sqlmap_cmd(
    binary: str, finding: Finding, verify_dir: Path
) -> list[str]:
    """Build the sqlmap command line (detection mode only).

    Safety: only --level=1, --risk=1, --batch.  No exploitation options.
    """
    cmd = [
        binary,
        "-u", finding.url,
        "--batch",          # Non-interactive
        "--level=1",        # Lowest detection level
        "--risk=1",         # Lowest risk setting
        "--output-dir", str(verify_dir),
        "--technique=B",    # Boolean-based only (fastest)
    ]
    if finding.parameter:
        cmd.extend(["-p", finding.parameter])
    if finding.method.upper() == "POST":
        cmd.extend(["--method", "POST"])
    return cmd


async def _verify_xss(
    finding: Finding,
    scan_id: str,
    out_dir: Path,
    guard: TargetGuard,
) -> None:
    """Re-test a suspected XSS with dalfox."""
    if not finding.url:
        finding.verification = Verification.NOT_APPLICABLE
        return

    guard.check(finding.url)

    binary = shutil.which("dalfox")
    if not binary:
        logger.warning("[verify] dalfox not found — marking needs_review")
        finding.verification = Verification.NEEDS_REVIEW
        return

    verify_dir = out_dir / "verify" / "dalfox"
    verify_dir.mkdir(parents=True, exist_ok=True)
    output_file = verify_dir / "dalfox_output.json"

    cmd = [
        binary, "url", finding.url,
        "--output", str(output_file),
        "--format", "json",
        "--silence",
    ]
    if finding.parameter:
        cmd.extend(["--param", finding.parameter])

    logger.info("[verify/dalfox] Checking: %s param=%s", finding.url, finding.parameter)
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.wait_for(proc.communicate(), timeout=120)

        if output_file.exists():
            text = output_file.read_text().strip()
            if text:
                try:
                    results = json.loads(text)
                    if isinstance(results, list) and len(results) > 0:
                        finding.verification = Verification.VERIFIED
                        finding.confidence = Confidence.HIGH
                        logger.info("[verify/dalfox] VERIFIED: %s", finding.title)
                        return
                except json.JSONDecodeError:
                    pass

        finding.verification = Verification.SUPPRESSED
        logger.info("[verify/dalfox] SUPPRESSED: %s", finding.title)

    except TimeoutError:
        proc.kill()
        finding.verification = Verification.NEEDS_REVIEW
