"""Evaluation metrics — compute precision, recall, F1 from ground truth.

Matches findings to ground truth entries using documented rules,
then computes TP, FP, FN, precision, recall, F1 per configuration
and per OWASP category.
"""

from __future__ import annotations

import csv
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import yaml

if TYPE_CHECKING:
    from pathlib import Path

    from wavsaf.models import Finding

logger = logging.getLogger(__name__)


@dataclass
class GroundTruthEntry:
    """A known vulnerability from the ground truth file."""

    title: str
    url: str
    parameter: str
    vuln_class: str
    cwe: int
    method: str = ""


@dataclass
class MetricsResult:
    """Precision/recall/F1 for one configuration."""

    config_name: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    findings_total: int = 0
    ground_truth_total: int = 0
    per_category: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


def load_ground_truth(path: Path) -> list[GroundTruthEntry]:
    """Load ground truth from a YAML file."""
    with open(path) as fh:
        data = yaml.safe_load(fh)

    entries: list[GroundTruthEntry] = []
    for v in data.get("vulnerabilities", []):
        entries.append(
            GroundTruthEntry(
                title=str(v.get("title", "")),
                url=str(v.get("url", "")),
                parameter=str(v.get("parameter", "")),
                vuln_class=str(v.get("vuln_class", "")),
                cwe=int(v.get("cwe", 0)),
                method=str(v.get("method", "")),
            )
        )
    return entries


def _match_key(url: str, parameter: str, vuln_class: str) -> str:
    """Create a matching key from URL path, parameter and vuln class.

    Matching rules:
    - Compare URL paths (ignore scheme/host since targets may differ).
    - Compare parameters (case-insensitive).
    - Compare vuln_class strings.
    """
    parsed = urlparse(url)
    path = parsed.path.rstrip("/").lower()
    return f"{path}|{parameter.lower()}|{vuln_class.lower()}"


def compute_metrics(
    findings: list[Finding],
    ground_truth: list[GroundTruthEntry],
    config_name: str = "default",
) -> MetricsResult:
    """Match findings to ground truth and compute metrics.

    A finding matches a GT entry if they share the same URL path +
    parameter + vuln_class.
    """
    result = MetricsResult(
        config_name=config_name,
        findings_total=len(findings),
        ground_truth_total=len(ground_truth),
    )

    gt_keys = {
        _match_key(gt.url, gt.parameter, gt.vuln_class): gt
        for gt in ground_truth
    }
    finding_keys = {
        _match_key(f.url, f.parameter, f.vuln_class): f
        for f in findings
    }

    matched = set(gt_keys.keys()) & set(finding_keys.keys())
    result.tp = len(matched)
    result.fp = len(finding_keys) - len(matched)
    result.fn = len(gt_keys) - len(matched)

    return result


def export_csv(results: list[MetricsResult], output_path: Path) -> None:
    """Export metrics results to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "config", "tp", "fp", "fn", "precision", "recall", "f1",
            "findings_total", "ground_truth_total",
        ])
        for r in results:
            writer.writerow([
                r.config_name, r.tp, r.fp, r.fn,
                f"{r.precision:.4f}", f"{r.recall:.4f}", f"{r.f1:.4f}",
                r.findings_total, r.ground_truth_total,
            ])
    logger.info("Metrics exported to %s", output_path)
