"""Tests for the analysis pipeline — normalise, correlate, verify, score."""

from __future__ import annotations

from wavsaf.analysis.correlate import correlate_findings
from wavsaf.analysis.normalise import canonicalise_url
from wavsaf.analysis.verify import FORBIDDEN_SQLMAP_OPTIONS, _build_sqlmap_cmd
from wavsaf.models import Finding, Severity


class TestCanonicalisUrl:
    def test_strips_fragment(self) -> None:
        assert "#section" not in canonicalise_url("http://127.0.0.1:3000/page#section")

    def test_sorts_query_params(self) -> None:
        result = canonicalise_url("http://127.0.0.1:3000/search?z=1&a=2")
        assert result.index("a=2") < result.index("z=1")

    def test_strips_session_params(self) -> None:
        result = canonicalise_url("http://127.0.0.1:3000/page?token=abc&q=test")
        assert "token" not in result
        assert "q=test" in result

    def test_removes_default_http_port(self) -> None:
        result = canonicalise_url("http://example.com:80/path")
        assert ":80" not in result

    def test_removes_default_https_port(self) -> None:
        result = canonicalise_url("https://example.com:443/path")
        assert ":443" not in result

    def test_lowercase_scheme_and_host(self) -> None:
        result = canonicalise_url("HTTP://EXAMPLE.COM/Path")
        assert result.startswith("http://example.com/")


class TestCorrelateFindings:
    def test_duplicates_merge(self) -> None:
        findings = [
            Finding(
                title="XSS in search", url="http://127.0.0.1:3000/search?q=test",
                parameter="q", vuln_class="xss", engines=["zap"], severity=Severity.HIGH,
            ),
            Finding(
                title="Reflected XSS", url="http://127.0.0.1:3000/search?q=test",
                parameter="q", vuln_class="xss", engines=["nuclei"], severity=Severity.MEDIUM,
            ),
        ]
        merged = correlate_findings(findings)
        assert len(merged) == 1
        assert "zap" in merged[0].engines
        assert "nuclei" in merged[0].engines
        # Keep highest severity
        assert merged[0].severity == Severity.HIGH

    def test_different_params_stay_separate(self) -> None:
        findings = [
            Finding(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss", engines=["zap"],
            ),
            Finding(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="name", vuln_class="xss", engines=["nuclei"],
            ),
        ]
        merged = correlate_findings(findings)
        assert len(merged) == 2

    def test_different_vuln_class_stay_separate(self) -> None:
        findings = [
            Finding(
                title="XSS", url="http://127.0.0.1:3000/login",
                parameter="email", vuln_class="xss", engines=["zap"],
            ),
            Finding(
                title="SQLi", url="http://127.0.0.1:3000/login",
                parameter="email", vuln_class="sqli", engines=["nuclei"],
            ),
        ]
        merged = correlate_findings(findings)
        assert len(merged) == 2

    def test_engine_lists_combine(self) -> None:
        findings = [
            Finding(
                title="SQLi", url="http://127.0.0.1:3000/login",
                parameter="email", vuln_class="sqli",
                engines=["zap"], engine_refs=["40018"],
            ),
            Finding(
                title="SQLi", url="http://127.0.0.1:3000/login",
                parameter="email", vuln_class="sqli",
                engines=["nuclei"], engine_refs=["sqli-detect"],
            ),
        ]
        merged = correlate_findings(findings)
        assert len(merged) == 1
        assert set(merged[0].engines) == {"zap", "nuclei"}
        assert set(merged[0].engine_refs) == {"40018", "sqli-detect"}

    def test_empty_input(self) -> None:
        assert correlate_findings([]) == []


class TestVerifySafety:
    def test_sqlmap_cmd_has_no_forbidden_options(self) -> None:
        """The sqlmap command line MUST NEVER contain exploitation options."""
        from pathlib import Path
        finding = Finding(
            title="SQLi", url="http://127.0.0.1:3000/login",
            parameter="email", vuln_class="sqli", method="POST",
        )
        cmd = _build_sqlmap_cmd("/usr/bin/sqlmap", finding, Path("/tmp/test"))
        cmd_set = set(cmd)
        violations = cmd_set & FORBIDDEN_SQLMAP_OPTIONS
        assert not violations, f"Forbidden options found: {violations}"

    def test_sqlmap_cmd_has_batch(self) -> None:
        from pathlib import Path
        finding = Finding(
            title="SQLi", url="http://127.0.0.1:3000/login",
            parameter="email", vuln_class="sqli",
        )
        cmd = _build_sqlmap_cmd("/usr/bin/sqlmap", finding, Path("/tmp/test"))
        assert "--batch" in cmd
        assert "--level=1" in cmd
        assert "--risk=1" in cmd
