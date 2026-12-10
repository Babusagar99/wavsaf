"""ZAP adapter — uses the zaproxy Python client against the ZAP daemon.

The daemon must be running on 127.0.0.1:8090 (started by start_zap.sh).
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import TYPE_CHECKING

from wavsaf.adapters.base import EngineAdapter
from wavsaf.models import Confidence, Finding, Severity

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

_ZAP_RISK_MAP: dict[str, Severity] = {
    "0": Severity.INFO,
    "1": Severity.LOW,
    "2": Severity.MEDIUM,
    "3": Severity.HIGH,
}

_ZAP_CONFIDENCE_MAP: dict[str, Confidence] = {
    "0": Confidence.LOW,    # False Positive
    "1": Confidence.LOW,
    "2": Confidence.MEDIUM,
    "3": Confidence.HIGH,
}


class ZapAdapter(EngineAdapter):
    """OWASP ZAP adapter using the zaproxy Python API client."""

    @property
    def name(self) -> str:
        return "zap"

    async def version(self) -> str:
        """Query the ZAP daemon for its version."""
        try:
            from zapv2 import ZAPv2
            api_key = os.environ.get("ZAP_API_KEY", "changeme")
            zap = ZAPv2(
                apikey=api_key,
                proxies={"http": "http://127.0.0.1:8090"},
            )
            return str(zap.core.version)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Cannot get ZAP version: %s", exc)
            return "unknown"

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
        """Run ZAP spider + active scan and collect alerts.

        The zaproxy client is synchronous and polls with ``time.sleep``, so the
        work runs in a worker thread to avoid blocking the event loop (which
        would stall the other engines and the dashboard).
        """
        self._check_target(target)
        import asyncio

        return await asyncio.to_thread(
            self._run_sync, target, scan_id, out_dir, rate_limit, timeout, extra or {},
        )

    def _run_sync(
        self,
        target: str,
        scan_id: str,
        out_dir: Path,
        rate_limit: int,
        timeout: int,
        extra: dict[str, object],
    ) -> list[Finding]:
        """Blocking ZAP workflow (spider → passive → active → alerts)."""
        from zapv2 import ZAPv2

        api_key = os.environ.get("ZAP_API_KEY", "changeme")
        zap = ZAPv2(
            apikey=api_key,
            proxies={"http": "http://127.0.0.1:8090"},
        )

        # Create a new context scoped to the target
        ctx_name = f"wavsaf-{scan_id}"
        ctx_id = zap.context.new_context(ctx_name)
        zap.context.include_in_context(ctx_name, f"{target}.*")

        # Set rate limit via scan policy delay
        zap.ascan.set_option_delay_in_ms(max(1, 1000 // rate_limit))

        # Spider
        logger.info("[zap] Starting spider on %s", target)
        spider_id = zap.spider.scan(target, contextname=ctx_name)
        deadline = time.time() + timeout
        while int(zap.spider.status(spider_id)) < 100:
            if time.time() > deadline:
                logger.warning("[zap] Spider timed out")
                zap.spider.stop(spider_id)
                break
            time.sleep(2)

        # AJAX spider (optional)
        if extra.get("ajax_spider", False):
            logger.info("[zap] Starting AJAX spider")
            zap.ajaxSpider.scan(target)
            while zap.ajaxSpider.status == "running":
                if time.time() > deadline:
                    zap.ajaxSpider.stop()
                    break
                time.sleep(2)

        # Wait for passive scan
        while int(zap.pscan.records_to_scan) > 0:
            if time.time() > deadline:
                break
            time.sleep(1)

        # Active scan
        logger.info("[zap] Starting active scan on %s", target)
        scan_id_zap = zap.ascan.scan(target, contextid=ctx_id)
        while int(zap.ascan.status(scan_id_zap)) < 100:
            if time.time() > deadline:
                logger.warning("[zap] Active scan timed out")
                zap.ascan.stop(scan_id_zap)
                break
            time.sleep(5)

        # Collect alerts
        alerts = zap.core.alerts(baseurl=target)

        # Save raw output
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_file = out_dir / "zap_alerts.json"
        raw_file.write_text(json.dumps(alerts, indent=2))

        # Parse alerts into findings
        findings = parse_zap_alerts(alerts, scan_id)

        # Cleanup context
        import contextlib
        with contextlib.suppress(Exception):
            zap.context.remove_context(ctx_name)

        return findings


def parse_zap_alerts(
    alerts: list[dict[str, object]], scan_id: str = ""
) -> list[Finding]:
    """Parse ZAP JSON alerts into Finding objects.

    This function is used both by the live adapter and by unit tests
    with fixture data.
    """
    findings: list[Finding] = []
    for alert in alerts:
        risk = str(alert.get("risk", "0"))
        conf = str(alert.get("confidence", "1"))

        cwe_raw = str(alert.get("cweid", ""))
        cwe_id = int(cwe_raw) if cwe_raw.isdigit() else None

        findings.append(
            Finding(
                scan_id=scan_id,
                title=str(alert.get("name", alert.get("alert", ""))),
                vuln_class=_vuln_class_from_zap(str(alert.get("pluginId", ""))),
                description=str(alert.get("description", "")),
                url=str(alert.get("url", "")),
                method=str(alert.get("method", "")),
                parameter=str(alert.get("param", "")),
                evidence=str(alert.get("evidence", ""))[:500],
                cwe_id=cwe_id,
                engines=["zap"],
                engine_refs=[str(alert.get("alertRef", alert.get("pluginId", "")))],
                confidence=_ZAP_CONFIDENCE_MAP.get(conf, Confidence.LOW),
                severity=_ZAP_RISK_MAP.get(risk, Severity.INFO),
                remediation=str(alert.get("solution", "")),
            )
        )
    return findings


def _vuln_class_from_zap(plugin_id: str) -> str:
    """Map ZAP plugin IDs to vuln class names."""
    mapping: dict[str, str] = {
        "40012": "xss",
        "40014": "xss",
        "40018": "sqli",
        "40019": "sqli",
        "40020": "sqli",
        "40024": "sqli",
        "90019": "command_injection",
        "90020": "command_injection",
        "6": "path_traversal",
        "7": "path_traversal",
        "10020": "header_missing",
        "10021": "header_missing",
        "10038": "header_missing",
        "10054": "header_missing",
        "10055": "header_missing",
        "10202": "info_disclosure",
        "10010": "info_disclosure",
        "10011": "info_disclosure",
        "40016": "csrf",
    }
    return mapping.get(plugin_id, "other")
