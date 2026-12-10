"""Tests for adapter fixture parsing — Phases 3–5."""

from __future__ import annotations

from pathlib import Path

import pytest

from wavsaf.adapters.nikto import parse_nikto_json
from wavsaf.adapters.nuclei import parse_nuclei_jsonl
from wavsaf.adapters.wapiti import parse_wapiti_json
from wavsaf.adapters.zap import parse_zap_alerts
from wavsaf.guard import TargetGuard, TargetNotAllowedError
from wavsaf.recon.testssl import parse_testssl_json
from wavsaf.recon.whatweb import parse_whatweb_json

FIXTURES = Path(__file__).parent / "fixtures"


class TestZapParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "zap" / "alerts.json").read_text()
        import json
        alerts = json.loads(text)
        findings = parse_zap_alerts(alerts, "test-scan")
        assert len(findings) >= 2
        assert all(f.engines == ["zap"] for f in findings)
        assert any(f.vuln_class == "xss" for f in findings)
        assert any(f.vuln_class == "sqli" for f in findings)

    def test_findings_have_urls(self) -> None:
        import json
        alerts = json.loads((FIXTURES / "zap" / "alerts.json").read_text())
        findings = parse_zap_alerts(alerts)
        for f in findings:
            assert f.url.startswith("http")


class TestNucleiParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "nuclei" / "output.jsonl").read_text()
        findings = parse_nuclei_jsonl(text, "test-scan")
        assert len(findings) >= 2
        assert all(f.engines == ["nuclei"] for f in findings)

    def test_cwe_extracted(self) -> None:
        text = (FIXTURES / "nuclei" / "output.jsonl").read_text()
        findings = parse_nuclei_jsonl(text)
        cwe_findings = [f for f in findings if f.cwe_id is not None]
        assert len(cwe_findings) >= 1


class TestWapitiParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "wapiti" / "output.json").read_text()
        findings = parse_wapiti_json(text, "test-scan", "http://127.0.0.1:3000")
        assert len(findings) >= 2
        assert all(f.engines == ["wapiti"] for f in findings)

    def test_xss_detected(self) -> None:
        text = (FIXTURES / "wapiti" / "output.json").read_text()
        findings = parse_wapiti_json(text, target="http://127.0.0.1:3000")
        assert any(f.vuln_class == "xss" for f in findings)


class TestNiktoParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "nikto" / "output.json").read_text()
        findings = parse_nikto_json(text, "test-scan", "http://127.0.0.1:3000")
        assert len(findings) >= 1
        assert all(f.engines == ["nikto"] for f in findings)


class TestWhatWebParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "whatweb" / "output.json").read_text()
        recon, findings = parse_whatweb_json(text)
        assert "technologies" in recon
        assert len(findings) >= 1


class TestTestsslParser:
    def test_parse_fixture(self) -> None:
        text = (FIXTURES / "testssl" / "output.json").read_text()
        recon, findings = parse_testssl_json(text, "https://127.0.0.1:3000")
        assert isinstance(recon, dict)


class TestAdapterGuard:
    def test_adapter_refuses_non_allowed_host(self) -> None:
        """Adapters must refuse targets not on the allow-list."""
        import tempfile
        import textwrap
        from pathlib import Path

        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
            f.write(textwrap.dedent("""\
                allowed_targets:
                  - host: "127.0.0.1"
                    ports: [3000]
            """))
            f.flush()
            guard = TargetGuard(allowlist_path=Path(f.name))

        with pytest.raises(TargetNotAllowedError):
            guard.check("http://evil.com:3000")
