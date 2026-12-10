"""Repository pattern for persisting scans, engine runs and findings.

Converts between Pydantic models and SQLAlchemy rows, supporting history
tracking (first_seen / last_seen, new / fixed / recurring between scans).
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from wavsaf.models import (
    Confidence,
    EngineRun,
    EngineRunStatus,
    Finding,
    Scan,
    Severity,
    Verification,
)
from wavsaf.storage.db import EngineRunRow, FindingRow, ScanRow

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class ScanRepository:
    """Persistence layer for scans and findings."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def save_scan(self, scan: Scan) -> None:
        """Persist a complete scan with its engine runs and findings."""
        row = ScanRow(
            id=scan.id,
            target=scan.target,
            profile=scan.profile,
            started=scan.started,
            finished=scan.finished,
            recon_json=json.dumps(scan.recon, default=str),
        )
        self.session.merge(row)

        for er in scan.engine_runs:
            er_row = EngineRunRow(
                id=er.id,
                scan_id=scan.id,
                engine=er.engine,
                version=er.version,
                started=er.started,
                finished=er.finished,
                status=er.status.value,
                error_message=er.error_message,
                finding_count=er.finding_count,
            )
            self.session.merge(er_row)

        for f in scan.findings:
            self._save_finding(f, scan.id)

        self.session.commit()
        logger.info("Saved scan %s with %d findings", scan.id, len(scan.findings))

    def _save_finding(self, f: Finding, scan_id: str) -> None:
        """Persist a single finding, tracking first_seen / last_seen."""
        # Check for existing finding with same key
        existing = (
            self.session.query(FindingRow)
            .filter_by(
                url=f.url,
                parameter=f.parameter,
                vuln_class=f.vuln_class,
            )
            .first()
        )

        now = datetime.now(UTC)
        if existing:
            f.first_seen = existing.first_seen
            f.last_seen = now
        else:
            f.first_seen = now
            f.last_seen = now

        row = FindingRow(
            id=f.id,
            scan_id=scan_id,
            title=f.title,
            vuln_class=f.vuln_class,
            description=f.description,
            url=f.url,
            method=f.method,
            parameter=f.parameter,
            evidence=f.evidence,
            cwe_id=f.cwe_id,
            owasp_2025=f.owasp_2025,
            engines_json=json.dumps(f.engines),
            engine_refs_json=json.dumps(f.engine_refs),
            confidence=f.confidence.value,
            verification=f.verification.value,
            cvss_vector=f.cvss_vector,
            cvss_score=f.cvss_score,
            severity=f.severity.value,
            remediation=f.remediation,
            first_seen=f.first_seen,
            last_seen=f.last_seen,
        )
        self.session.merge(row)

    def get_scan(self, scan_id: str) -> Scan | None:
        """Load a scan by ID."""
        row = self.session.get(ScanRow, scan_id)
        if not row:
            return None

        engine_runs = [
            self._er_from_row(er)
            for er in self.session.query(EngineRunRow)
            .filter_by(scan_id=scan_id)
            .all()
        ]
        findings = [
            self._finding_from_row(fr)
            for fr in self.session.query(FindingRow)
            .filter_by(scan_id=scan_id)
            .all()
        ]

        return Scan(
            id=row.id,
            target=row.target,
            profile=row.profile,
            started=row.started,
            finished=row.finished,
            engine_runs=engine_runs,
            findings=findings,
            recon=json.loads(row.recon_json) if row.recon_json else {},
        )

    def list_scans(self) -> list[Scan]:
        """List all scans (without loading full findings)."""
        rows = self.session.query(ScanRow).order_by(ScanRow.started.desc()).all()
        scans: list[Scan] = []
        for row in rows:
            finding_count = (
                self.session.query(FindingRow).filter_by(scan_id=row.id).count()
            )
            scans.append(
                Scan(
                    id=row.id,
                    target=row.target,
                    profile=row.profile,
                    started=row.started,
                    finished=row.finished,
                    findings=[Finding(title="placeholder")] * finding_count,
                )
            )
        return scans

    def diff_scans(
        self, scan_a_id: str, scan_b_id: str
    ) -> dict[str, list[Finding]]:
        """Compare two scans: new, fixed, recurring findings.

        Returns dict with keys: 'new', 'fixed', 'recurring'.
        """
        a_findings = {
            self._finding_key(f): f
            for f in self.session.query(FindingRow).filter_by(scan_id=scan_a_id).all()
        }
        b_findings = {
            self._finding_key(f): f
            for f in self.session.query(FindingRow).filter_by(scan_id=scan_b_id).all()
        }

        a_keys = set(a_findings.keys())
        b_keys = set(b_findings.keys())

        return {
            "new": [self._finding_from_row(b_findings[k]) for k in b_keys - a_keys],
            "fixed": [self._finding_from_row(a_findings[k]) for k in a_keys - b_keys],
            "recurring": [self._finding_from_row(b_findings[k]) for k in a_keys & b_keys],
        }

    @staticmethod
    def _finding_key(row: FindingRow) -> str:
        return f"{row.url}|{row.parameter}|{row.vuln_class}"

    @staticmethod
    def _finding_from_row(row: FindingRow) -> Finding:
        return Finding(
            id=row.id,
            scan_id=row.scan_id,
            title=row.title,
            vuln_class=row.vuln_class,
            description=row.description,
            url=row.url,
            method=row.method,
            parameter=row.parameter,
            evidence=row.evidence,
            cwe_id=row.cwe_id,
            owasp_2025=row.owasp_2025,
            engines=json.loads(row.engines_json) if row.engines_json else [],
            engine_refs=json.loads(row.engine_refs_json) if row.engine_refs_json else [],
            confidence=Confidence(row.confidence),
            verification=Verification(row.verification),
            cvss_vector=row.cvss_vector,
            cvss_score=row.cvss_score,
            severity=Severity(row.severity),
            remediation=row.remediation,
            first_seen=row.first_seen,
            last_seen=row.last_seen,
        )

    @staticmethod
    def _er_from_row(row: EngineRunRow) -> EngineRun:
        return EngineRun(
            id=row.id,
            scan_id=row.scan_id,
            engine=row.engine,
            version=row.version,
            started=row.started,
            finished=row.finished,
            status=EngineRunStatus(row.status),
            error_message=row.error_message,
            finding_count=row.finding_count,
        )
