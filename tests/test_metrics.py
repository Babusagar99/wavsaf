"""Tests for eval/metrics.py — precision, recall, F1 computation."""

from __future__ import annotations

# Avoid direct import issues — import the module path
import sys
from pathlib import Path

from wavsaf.models import Finding

sys.path.insert(0, str(Path(__file__).parent.parent / "eval"))

from metrics import (  # noqa: E402
    GroundTruthEntry,
    compute_metrics,
)


class TestComputeMetrics:
    def test_perfect_detection(self) -> None:
        """All GT entries found, no false positives."""
        gt = [
            GroundTruthEntry(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss", cwe=79,
            ),
        ]
        findings = [
            Finding(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss",
            ),
        ]
        result = compute_metrics(findings, gt, "test")
        assert result.tp == 1
        assert result.fp == 0
        assert result.fn == 0
        assert result.precision == 1.0
        assert result.recall == 1.0
        assert result.f1 == 1.0

    def test_missed_vulnerability(self) -> None:
        """GT has entries not found by scanner."""
        gt = [
            GroundTruthEntry(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss", cwe=79,
            ),
            GroundTruthEntry(
                title="SQLi", url="http://127.0.0.1:3000/login",
                parameter="email", vuln_class="sqli", cwe=89,
            ),
        ]
        findings = [
            Finding(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss",
            ),
        ]
        result = compute_metrics(findings, gt, "test")
        assert result.tp == 1
        assert result.fn == 1
        assert result.recall == 0.5

    def test_false_positive(self) -> None:
        """Scanner reports something not in GT."""
        gt = [
            GroundTruthEntry(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss", cwe=79,
            ),
        ]
        findings = [
            Finding(
                title="XSS", url="http://127.0.0.1:3000/search",
                parameter="q", vuln_class="xss",
            ),
            Finding(
                title="Fake", url="http://127.0.0.1:3000/other",
                parameter="x", vuln_class="other",
            ),
        ]
        result = compute_metrics(findings, gt, "test")
        assert result.tp == 1
        assert result.fp == 1
        assert result.precision == 0.5

    def test_empty_inputs(self) -> None:
        result = compute_metrics([], [], "empty")
        assert result.tp == 0
        assert result.precision == 0.0
        assert result.recall == 0.0
        assert result.f1 == 0.0
