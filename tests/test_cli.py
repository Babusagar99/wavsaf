"""Tests for wavsaf.cli — CLI commands."""

from __future__ import annotations

from typer.testing import CliRunner

from wavsaf.cli import app

runner = CliRunner()


class TestDoctorCommand:
    """The 'doctor' command should run without crashing on any platform."""

    def test_doctor_runs(self) -> None:
        """doctor should exit cleanly (code 0) even when tools are missing."""
        result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0, result.output

    def test_doctor_shows_architecture(self) -> None:
        """doctor output should include the CPU architecture."""
        result = runner.invoke(app, ["doctor"])
        assert "Arch" in result.output

    def test_doctor_shows_scanner_table(self) -> None:
        """doctor output should list scanner tool names."""
        result = runner.invoke(app, ["doctor"])
        assert "ZAP" in result.output

    def test_doctor_shows_targets(self) -> None:
        """doctor output should mention lab targets."""
        result = runner.invoke(app, ["doctor"])
        assert "Juice Shop" in result.output

    def test_doctor_shows_mac_note(self) -> None:
        """doctor should show the 'expected on Mac' note."""
        result = runner.invoke(app, ["doctor"])
        assert "development Mac" in result.output
