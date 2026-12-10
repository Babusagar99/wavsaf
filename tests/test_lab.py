"""Tests for the lab module."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from wavsaf.lab import lab_status


class TestLabStatus:
    @patch("wavsaf.lab.subprocess.run")
    @patch("wavsaf.lab.httpx.get")
    def test_status_reports_targets(
        self, mock_get: MagicMock, mock_run: MagicMock,
    ) -> None:
        """lab_status should report all three targets."""
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="")
        mock_get.side_effect = Exception("not running")

        statuses = lab_status()
        assert len(statuses) == 3
        names = {s["name"] for s in statuses}
        assert "Juice Shop" in names
        assert "DVWA" in names
        assert "WebGoat" in names
