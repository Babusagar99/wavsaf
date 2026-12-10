"""Pydantic models for the unified Finding schema, Scan and EngineRun.

These models are the canonical data structures used throughout WAVSAF.
Adapters produce list[Finding]; the orchestrator wraps everything in a Scan.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Confidence(enum.StrEnum):
    """How confident the engine (or combined engines) are in this finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Verification(enum.StrEnum):
    """Outcome of the automated re-check step.

    * verified      – a verification tool confirmed the issue.
    * suppressed    – re-test ran cleanly and found nothing (likely false-positive).
    * not_applicable – no verification method exists for this vuln class.
    * needs_review  – verification timed out or errored; human review needed.
    """

    VERIFIED = "verified"
    SUPPRESSED = "suppressed"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_REVIEW = "needs_review"


class Severity(enum.StrEnum):
    """CVSS-derived severity bucket."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EngineRunStatus(enum.StrEnum):
    """Status of a single engine's run."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------


def _new_id() -> str:
    """Generate a short, URL-safe unique identifier."""
    return uuid.uuid4().hex[:12]


def _now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


class Finding(BaseModel):
    """A single vulnerability finding in the unified schema.

    Every adapter normalises its raw output into this format.  Fields follow
    the specification in AGENTS.md exactly.
    """

    id: str = Field(default_factory=_new_id)
    scan_id: str = ""
    title: str
    vuln_class: str = ""
    description: str = ""
    url: str = ""
    method: str = ""
    parameter: str = ""
    evidence: str = ""
    cwe_id: int | None = None
    owasp_2025: str = "Unmapped"
    engines: list[str] = Field(default_factory=list)
    engine_refs: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.LOW
    verification: Verification = Verification.NOT_APPLICABLE
    cvss_vector: str = ""
    cvss_score: float = 0.0
    severity: Severity = Severity.INFO
    remediation: str = ""
    first_seen: datetime = Field(default_factory=_now)
    last_seen: datetime = Field(default_factory=_now)


class EngineRun(BaseModel):
    """Metadata about one engine's execution within a scan."""

    id: str = Field(default_factory=_new_id)
    scan_id: str = ""
    engine: str
    version: str = ""
    started: datetime | None = None
    finished: datetime | None = None
    status: EngineRunStatus = EngineRunStatus.PENDING
    error_message: str = ""
    finding_count: int = 0


class Scan(BaseModel):
    """Top-level scan record grouping engine runs and findings."""

    id: str = Field(default_factory=_new_id)
    target: str
    profile: str = "full"
    started: datetime = Field(default_factory=_now)
    finished: datetime | None = None
    engine_runs: list[EngineRun] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    recon: dict[str, object] = Field(default_factory=dict)

    @property
    def finding_count(self) -> int:
        """Total number of findings in this scan."""
        return len(self.findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        """Count of findings per severity level."""
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
