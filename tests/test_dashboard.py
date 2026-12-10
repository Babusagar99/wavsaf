"""Tests for the FastAPI dashboard routes.

Includes a link-crawler test: every internal link rendered on the main pages
must resolve (no 404).  That test would have caught the ``/scan/new`` →
"Scan not found" bug.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest
from fastapi.testclient import TestClient

from wavsaf.dashboard import app as dashboard
from wavsaf.models import Finding, Scan, Severity
from wavsaf.storage.db import get_session_factory, init_db
from wavsaf.storage.repository import ScanRepository

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_url = f"sqlite:///{tmp_path}/dash.db"
    monkeypatch.setenv("DATABASE_URL", db_url)
    init_db(db_url)
    with get_session_factory(db_url)() as session:
        ScanRepository(session).save_scan(
            Scan(
                id="scan-1",
                target="http://127.0.0.1:3000",
                profile="quick",
                findings=[
                    Finding(
                        id="f-1", scan_id="scan-1", title="Reflected XSS",
                        vuln_class="xss", url="http://127.0.0.1:3000/search",
                        parameter="q", engines=["zap", "nuclei"],
                        severity=Severity.HIGH, owasp_2025="A05", cwe_id=79,
                    ),
                    Finding(
                        id="f-2", scan_id="scan-1", title="Missing CSP",
                        vuln_class="header_missing", url="http://127.0.0.1:3000/",
                        engines=["nikto"], severity=Severity.LOW,
                    ),
                ],
            )
        )
    dashboard._JOBS.clear()
    return TestClient(dashboard.app)


class TestPages:
    def test_overview_renders_real_scan(self, client: TestClient) -> None:
        r = client.get("/")
        assert r.status_code == 200
        assert "scan-1" in r.text
        assert "Baseline Scan" not in r.text  # no fake placeholder chart data

    def test_new_scan_page_is_not_treated_as_scan_id(self, client: TestClient) -> None:
        r = client.get("/scan/new")
        assert r.status_code == 200
        assert "Launch" in r.text
        assert "not found" not in r.text.lower()

    def test_legacy_start_scan_redirects(self, client: TestClient) -> None:
        r = client.get("/start-scan", follow_redirects=False)
        assert r.status_code in (302, 307)
        assert r.headers["location"] == "/scan/new"

    def test_scan_detail(self, client: TestClient) -> None:
        r = client.get("/scan/scan-1")
        assert r.status_code == 200
        assert "Reflected XSS" in r.text

    def test_unknown_scan_shows_styled_not_found(self, client: TestClient) -> None:
        r = client.get("/scan/does-not-exist")
        assert "Scan not found" in r.text
        assert "Launch Scan" in r.text

    def test_finding_detail(self, client: TestClient) -> None:
        r = client.get("/finding/scan-1/f-1")
        assert r.status_code == 200
        assert "Reflected XSS" in r.text

    def test_compare_without_params(self, client: TestClient) -> None:
        assert client.get("/compare").status_code == 200

    def test_compare_with_params(self, client: TestClient) -> None:
        r = client.get("/compare?scan_a=scan-1&scan_b=scan-1")
        assert r.status_code == 200

    def test_html_and_json_reports(self, client: TestClient) -> None:
        assert client.get("/report/scan-1/html").status_code == 200
        r = client.get("/report/scan-1/json")
        assert r.status_code == 200
        assert r.json()["scan"]["id"] == "scan-1"

    def test_unknown_report_format(self, client: TestClient) -> None:
        assert client.get("/report/scan-1/docx").status_code == 400


class TestLinks:
    @pytest.mark.parametrize("page", ["/", "/scan/scan-1", "/scan/new", "/compare"])
    def test_internal_links_resolve(self, client: TestClient, page: str) -> None:
        html = client.get(page).text
        hrefs = set(re.findall(r'href="(/[^"#{]*)"', html))
        hrefs = {h for h in hrefs if not h.startswith("/static") and "/pdf" not in h}
        assert hrefs, f"no internal links found on {page}"
        for href in hrefs:
            r = client.get(href)
            assert r.status_code != 404, f"{page} links to {href} which returns 404"


class TestScanApi:
    def test_start_rejects_non_allowlisted_target(self, client: TestClient) -> None:
        r = client.post(
            "/api/scan/start", json={"target": "http://example.com", "profile": "quick"},
        )
        assert r.status_code == 400

    def test_start_rejects_unknown_profile(self, client: TestClient) -> None:
        r = client.post(
            "/api/scan/start", json={"target": "http://127.0.0.1:3000", "profile": "nope"},
        )
        assert r.status_code == 400

    def test_start_returns_scan_id_and_status_is_pollable(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        calls: list[tuple[object, ...]] = []
        monkeypatch.setattr(dashboard, "_scan_worker", lambda *a: calls.append(a))
        r = client.post(
            "/api/scan/start",
            json={"target": "http://127.0.0.1:3000", "profile": "quick",
                  "engines": ["nuclei", "whatweb"]},
        )
        assert r.status_code == 200
        scan_id = r.json()["scan_id"]
        status = client.get(f"/api/scan/{scan_id}/status").json()
        assert status["status"] == "running"
        assert status["logs"]
        # unknown engines (recon tools) are filtered out before the orchestrator sees them
        assert calls and calls[0][3] == ["nuclei"]

    def test_status_of_stored_scan_is_completed(self, client: TestClient) -> None:
        assert client.get("/api/scan/scan-1/status").json()["status"] == "completed"

    def test_status_of_unknown_scan_is_404(self, client: TestClient) -> None:
        assert client.get("/api/scan/nope/status").status_code == 404

    def test_list_scans(self, client: TestClient) -> None:
        data = client.get("/api/scans").json()
        assert data[0]["id"] == "scan-1"
        assert data[0]["findings"] == 2
