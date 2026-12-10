"""Tests for storage — SQLite repository."""

from __future__ import annotations

from typing import TYPE_CHECKING

from wavsaf.models import (
    Confidence,
    EngineRun,
    EngineRunStatus,
    Finding,
    Scan,
    Severity,
)
from wavsaf.storage.db import Base, get_engine
from wavsaf.storage.repository import ScanRepository

if TYPE_CHECKING:
    from pathlib import Path


def _setup_db(tmp_path: Path) -> ScanRepository:
    """Create an in-memory test database and return a repository."""
    db_url = f"sqlite:///{tmp_path}/test.db"
    from sqlalchemy.orm import sessionmaker
    engine = get_engine(db_url)
    Base.metadata.create_all(engine)  # type: ignore[arg-type]
    session_factory = sessionmaker(bind=engine)  # type: ignore[arg-type]
    session = session_factory()
    return ScanRepository(session)


class TestScanRepository:
    def test_save_and_load_scan(self, tmp_path: Path) -> None:
        repo = _setup_db(tmp_path)
        scan = Scan(
            id="test-scan-1",
            target="http://127.0.0.1:3000",
            profile="full",
            findings=[
                Finding(
                    id="f1", scan_id="test-scan-1",
                    title="XSS", vuln_class="xss",
                    url="http://127.0.0.1:3000/search",
                    parameter="q", engines=["zap"],
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                ),
            ],
            engine_runs=[
                EngineRun(
                    id="er1", scan_id="test-scan-1",
                    engine="zap", version="2.15.0",
                    status=EngineRunStatus.COMPLETED,
                    finding_count=1,
                ),
            ],
        )
        repo.save_scan(scan)

        loaded = repo.get_scan("test-scan-1")
        assert loaded is not None
        assert loaded.target == "http://127.0.0.1:3000"
        assert len(loaded.findings) == 1
        assert loaded.findings[0].title == "XSS"
        assert loaded.findings[0].severity == Severity.HIGH

    def test_list_scans(self, tmp_path: Path) -> None:
        repo = _setup_db(tmp_path)
        for i in range(3):
            repo.save_scan(Scan(
                id=f"scan-{i}",
                target="http://127.0.0.1:3000",
            ))
        scans = repo.list_scans()
        assert len(scans) == 3

    def test_diff_scans(self, tmp_path: Path) -> None:
        repo = _setup_db(tmp_path)
        repo.save_scan(Scan(
            id="scan-a",
            target="http://127.0.0.1:3000",
            findings=[
                Finding(id="fa1", title="XSS", vuln_class="xss",
                        url="http://127.0.0.1:3000/search", parameter="q"),
                Finding(id="fa2", title="SQLi", vuln_class="sqli",
                        url="http://127.0.0.1:3000/login", parameter="email"),
            ],
        ))
        repo.save_scan(Scan(
            id="scan-b",
            target="http://127.0.0.1:3000",
            findings=[
                Finding(id="fb1", title="XSS", vuln_class="xss",
                        url="http://127.0.0.1:3000/search", parameter="q"),
                Finding(id="fb3", title="SSRF", vuln_class="ssrf",
                        url="http://127.0.0.1:3000/api", parameter="url"),
            ],
        ))
        diff = repo.diff_scans("scan-a", "scan-b")
        assert len(diff["recurring"]) == 1  # XSS in both
        assert len(diff["fixed"]) == 1      # SQLi only in A
        assert len(diff["new"]) == 1        # SSRF only in B

    def test_scan_not_found(self, tmp_path: Path) -> None:
        repo = _setup_db(tmp_path)
        assert repo.get_scan("nonexistent") is None
