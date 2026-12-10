"""Unit tests for Jinja2 template rendering in reporting and dashboard."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import jinja2
import pytest

from wavsaf.models import (
    Confidence,
    EngineRun,
    Finding,
    Scan,
    Severity,
    Verification,
)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def sample_scan() -> Scan:
    """Return a representative Scan instance with diverse findings."""
    now = datetime(2026, 10, 3, 12, 0, 0, tzinfo=UTC)
    findings = [
        Finding(
            id="f-xss-1",
            scan_id="scan-abc-123",
            title="Reflected XSS in search endpoint",
            vuln_class="xss",
            description="The search parameter q reflects unescaped user input.",
            url="http://127.0.0.1:3000/search",
            method="GET",
            parameter="q",
            evidence="<script>alert(1)</script> reflected in response",
            cwe_id=79,
            owasp_2025="A03:2025",
            engines=["zap", "nuclei"],
            engine_refs=["40012", "xss-reflection"],
            confidence=Confidence.HIGH,
            verification=Verification.VERIFIED,
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            cvss_score=7.1,
            severity=Severity.HIGH,
            remediation="Apply HTML entity encoding to user-supplied input.",
            first_seen=now,
            last_seen=now,
        ),
        Finding(
            id="f-sqli-suppressed",
            scan_id="scan-abc-123",
            title="Heuristic blind SQL injection anomaly",
            vuln_class="sqli",
            description="Time-based anomaly flagged by preliminary crawler.",
            url="http://127.0.0.1:3000/rest/items",
            method="GET",
            parameter="id",
            evidence="Response delay of 3.2s observed on single probe",
            cwe_id=89,
            owasp_2025="A03:2025",
            engines=["wapiti"],
            confidence=Confidence.LOW,
            verification=Verification.SUPPRESSED,
            cvss_score=5.0,
            severity=Severity.MEDIUM,
            remediation="Ensure parameterized SQL queries are used.",
            first_seen=now,
            last_seen=now,
        ),
        Finding(
            id="f-header-missing",
            scan_id="scan-abc-123",
            title="Missing Content-Security-Policy Header",
            vuln_class="header_missing",
            description="CSP header not supplied in HTTP response.",
            url="http://127.0.0.1:3000/",
            method="GET",
            parameter="",
            evidence="Content-Security-Policy header absent",
            cwe_id=693,
            owasp_2025="A05:2025",
            engines=["nikto"],
            confidence=Confidence.MEDIUM,
            verification=Verification.NOT_APPLICABLE,
            cvss_score=3.1,
            severity=Severity.LOW,
            remediation="Configure a restrictive Content-Security-Policy header.",
            first_seen=now,
            last_seen=now,
        ),
    ]

    engine_runs = [
        EngineRun(
            engine="zap",
            version="2.15.0",
            finding_count=1,
            started=now,
            finished=now,
        ),
        EngineRun(
            engine="nuclei",
            version="3.3.0",
            finding_count=1,
            started=now,
            finished=now,
        ),
        EngineRun(
            engine="wapiti",
            version="3.1.8",
            finding_count=1,
            started=now,
            finished=now,
        ),
    ]

    return Scan(
        id="scan-abc-123",
        target="http://127.0.0.1:3000",
        profile="full",
        started=now,
        finished=now,
        engine_runs=engine_runs,
        findings=findings,
    )


def test_report_template_rendering(sample_scan: Scan) -> None:
    """Verify that report.html.j2 compiles and renders completely."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "reporting" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("report.html.j2")

    rendered = template.render(scan=sample_scan, findings=sample_scan.findings)

    assert "WAVSAF Vulnerability Assessment Report" in rendered
    assert "http://127.0.0.1:3000" in rendered
    assert "Executive Summary" in rendered
    assert "OWASP Top 10:2025 Coverage" in rendered
    assert "Reflected XSS in search endpoint" in rendered
    assert "Suppressed Findings Appendix" in rendered
    assert "Methodology Notes" in rendered
    assert "VERIFIED" in rendered
    assert "SUPPRESSED" in rendered


def test_dashboard_base_template() -> None:
    """Verify that base.html compiles and contains core navigation."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("base.html")

    rendered = template.render()
    assert "WAVSAF" in rendered
    assert "/static/chart.min.js" in rendered
    assert "bound to 127.0.0.1 only" in rendered


def test_dashboard_overview_template(sample_scan: Scan) -> None:
    """Verify that overview.html renders KPI tiles, charts and the scan table."""
    import json

    from wavsaf.dashboard.app import _aggregate, _scan_summary

    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("overview.html")

    agg = _aggregate([sample_scan])
    rendered = template.render(
        scans=[_scan_summary(sample_scan)],
        kpis=agg["kpis"],
        charts_json=json.dumps(agg["charts"]),
        running_jobs=[],
    )

    assert "Overview" in rendered
    assert "scan-abc-123" in rendered
    assert "timelineChart" in rendered
    assert "severityChart" in rendered
    assert "owaspChart" in rendered
    assert "engineChart" in rendered


def test_dashboard_scan_detail_template(sample_scan: Scan) -> None:
    """Verify that scan_detail.html renders charts, findings, and filters."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("scan_detail.html")

    rendered = template.render(scan=sample_scan, findings=sample_scan.findings)

    assert "scan-abc-123" in rendered
    assert "severityChart" in rendered
    assert "owaspChart" in rendered
    assert "engineChart" in rendered
    assert "severityFilter" in rendered
    assert "verificationFilter" in rendered
    assert "Reflected XSS in search endpoint" in rendered


def test_dashboard_finding_detail_template(sample_scan: Scan) -> None:
    """Verify that finding_detail.html renders all finding fields."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("finding_detail.html")

    finding = sample_scan.findings[0]
    rendered = template.render(scan=sample_scan, finding=finding)

    assert finding.title in rendered
    assert finding.url in rendered
    assert "7.1" in rendered
    assert "Verification Outcome" in rendered
    assert "Proof of Detection" in rendered
    assert "Remediation Guidance" in rendered


def test_dashboard_compare_template(sample_scan: Scan) -> None:
    """Verify that compare.html displays differential comparison sections."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("compare.html")

    rendered = template.render(
        all_scans=[sample_scan],
        scan_a=sample_scan,
        scan_b=sample_scan,
        new_findings=[sample_scan.findings[0]],
        fixed_findings=[],
        recurring_findings=[sample_scan.findings[1]],
    )

    assert "Differential Scan Comparison" in rendered
    assert "New Findings" in rendered
    assert "Fixed Findings" in rendered
    assert "Recurring Findings" in rendered


def test_dashboard_start_scan_template() -> None:
    """Verify that start_scan.html renders the launch form and monitor."""
    tpl_dir = _PROJECT_ROOT / "wavsaf" / "dashboard" / "templates"
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(tpl_dir)))
    template = env.get_template("start_scan.html")

    rendered = template.render(
        allowed_targets=[
            {"label": "OWASP Juice Shop", "url": "http://127.0.0.1:3000"},
            {"label": "DVWA", "url": "http://127.0.0.1:4280"},
        ],
        engines=("zap", "nuclei", "wapiti", "nikto"),
        profiles=("quick", "full", "api"),
        tools=[],
        scanners_available=False,
    )

    assert "Launch" in rendered
    assert "http://127.0.0.1:3000" in rendered
    assert "startScanForm" in rendered
    assert "progressArea" in rendered
    assert "No scanners detected" in rendered
