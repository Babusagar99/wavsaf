"""CVSS 4.0 scoring for findings.

Assigns a CVSS 4.0 base vector per vuln class from ``config/cvss_vectors.yaml``,
computes the score using the ``cvss`` library, and derives a severity bucket.
Per-finding vector overrides are supported.
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

from wavsaf.models import Finding, Severity

logger = logging.getLogger(__name__)

_CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"
_DEFAULT_VECTORS_PATH = _CONFIG_DIR / "cvss_vectors.yaml"

_vectors: dict[str, str] = {}
_loaded = False


def _load_vectors(path: Path | None = None) -> None:
    """Load CVSS vectors from YAML config."""
    global _vectors, _loaded  # noqa: PLW0603
    p = path or _DEFAULT_VECTORS_PATH
    if not p.exists():
        logger.warning("CVSS vectors file not found: %s", p)
        _loaded = True
        return
    with open(p) as fh:
        data = yaml.safe_load(fh)
    raw = data.get("vuln_class_vectors", {})
    _vectors = {}
    for vc, info in raw.items():
        if isinstance(info, dict):
            _vectors[vc] = str(info.get("vector", ""))
        else:
            _vectors[vc] = str(info)
    _loaded = True
    logger.debug("Loaded CVSS vectors for %d vuln classes", len(_vectors))


def _score_from_vector(vector: str) -> float:
    """Compute a CVSS 4.0 score from a vector string.

    Uses the ``cvss`` library.  Falls back to 0.0 on parse errors.
    """
    try:
        from cvss import CVSS4

        c = CVSS4(vector)
        return float(c.base_score)
    except Exception as exc:  # noqa: BLE001
        logger.debug("CVSS parse error for '%s': %s", vector, exc)
        # Fallback: try CVSS3 if vector starts with CVSS:3
        try:
            from cvss import CVSS3
            if vector.startswith("CVSS:3"):
                c3 = CVSS3(vector)
                return float(c3.base_score)
        except Exception:  # noqa: BLE001
            pass
        return 0.0


def _severity_from_score(score: float) -> Severity:
    """Derive severity bucket from CVSS score."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO


def score_finding(finding: Finding) -> Finding:
    """Assign a CVSS vector, score, and severity to a finding.

    If the finding already has a ``cvss_vector``, it is used as an override.
    Otherwise, the default vector for its ``vuln_class`` is looked up.
    """
    if not _loaded:
        _load_vectors()

    if not finding.cvss_vector:
        vector = _vectors.get(finding.vuln_class, _vectors.get("default", ""))
        finding.cvss_vector = vector
    else:
        vector = finding.cvss_vector

    if vector:
        finding.cvss_score = _score_from_vector(vector)
        finding.severity = _severity_from_score(finding.cvss_score)
    return finding


def score_findings(findings: list[Finding]) -> list[Finding]:
    """Score all findings in a list."""
    for f in findings:
        score_finding(f)
    return findings
