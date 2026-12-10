"""Tests for wavsaf.models — Finding, Scan, EngineRun."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from wavsaf.models import (
    Confidence,
    EngineRun,
    EngineRunStatus,
    Finding,
    Scan,
    Severity,
    Verification,
)


class TestFinding:
    """Finding model instantiation and validation."""

    def test_minimal_finding(self) -> None:
        """A Finding with only the required 'title' field should be valid."""
        f = Finding(title="Test XSS")
        assert f.title == "Test XSS"
        assert f.severity == Severity.INFO
        assert f.confidence == Confidence.LOW
        assert f.verification == Verification.NOT_APPLICABLE
        assert f.owasp_2025 == "Unmapped"
        assert len(f.id) == 12

    def test_full_finding(self) -> None:
        """A Finding with all fields set should round-trip correctly."""
        now = datetime.now(UTC)
        f = Finding(
            title="SQL Injection",
            vuln_class="sqli",
            description="Blind SQL injection in login",
            url="http://127.0.0.1:3000/rest/user/login",
            method="POST",
            parameter="email",
            evidence="' OR 1=1--",
            cwe_id=89,
            owasp_2025="A03",
            engines=["zap", "nuclei"],
            engine_refs=["40018", "sqli-blind"],
            confidence=Confidence.HIGH,
            verification=Verification.VERIFIED,
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            cvss_score=9.3,
            severity=Severity.CRITICAL,
            remediation="Use parameterised queries",
            first_seen=now,
            last_seen=now,
        )
        assert f.cwe_id == 89
        assert "zap" in f.engines
        assert f.severity == Severity.CRITICAL

    def test_engines_list_default_empty(self) -> None:
        f = Finding(title="Test")
        assert f.engines == []

    def test_invalid_severity_rejected(self) -> None:
        with pytest.raises(ValidationError):
            Finding(title="Bad", severity="catastrophic")  # type: ignore[arg-type]

    def test_invalid_confidence_rejected(self) -> None:
        with pytest.raises(ValidationError):
            Finding(title="Bad", confidence="maybe")  # type: ignore[arg-type]

    def test_invalid_verification_rejected(self) -> None:
        with pytest.raises(ValidationError):
            Finding(title="Bad", verification="unknown")  # type: ignore[arg-type]


class TestEngineRun:
    """EngineRun model tests."""

    def test_default_status_pending(self) -> None:
        er = EngineRun(engine="zap")
        assert er.status == EngineRunStatus.PENDING
        assert er.engine == "zap"

    def test_failed_run(self) -> None:
        er = EngineRun(
            engine="nuclei",
            status=EngineRunStatus.FAILED,
            error_message="binary not found",
        )
        assert er.status == EngineRunStatus.FAILED
        assert er.error_message == "binary not found"


class TestScan:
    """Scan model tests."""

    def test_empty_scan(self) -> None:
        s = Scan(target="http://127.0.0.1:3000")
        assert s.target == "http://127.0.0.1:3000"
        assert s.finding_count == 0
        assert s.severity_counts == {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

    def test_scan_with_findings(self) -> None:
        s = Scan(
            target="http://127.0.0.1:3000",
            findings=[
                Finding(title="XSS", severity=Severity.HIGH),
                Finding(title="Info disclosure", severity=Severity.INFO),
                Finding(title="SQLi", severity=Severity.CRITICAL),
            ],
        )
        assert s.finding_count == 3
        assert s.severity_counts["high"] == 1
        assert s.severity_counts["critical"] == 1
        assert s.severity_counts["info"] == 1
