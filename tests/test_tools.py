"""Tests for wavsaf.tools — tool discovery and version checking."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

from wavsaf.tools import ToolSpec, check_tool, get_architecture

if TYPE_CHECKING:
    from pathlib import Path


class TestCheckTool:
    """Tool discovery and version extraction."""

    def test_tool_not_found(self) -> None:
        """A tool whose binary is not on PATH should be reported as missing."""
        spec = ToolSpec(
            name="FakeTool",
            binary="totally_nonexistent_binary_xyz",
            version_cmd=["totally_nonexistent_binary_xyz", "--version"],
            version_regex=r"(\d+\.\d+\.\d+)",
        )
        status = check_tool(spec)
        assert not status.found
        assert "not found" in status.error

    def test_tool_found_with_version(self, tmp_path: Path) -> None:
        """A tool that exists and prints a version string should be detected."""
        # Create a fake binary
        fake_bin = tmp_path / "faketool"
        fake_bin.write_text("#!/bin/sh\necho 'FakeTool version 1.2.3'\n")
        fake_bin.chmod(0o755)

        spec = ToolSpec(
            name="FakeTool",
            binary="faketool",
            version_cmd=[str(fake_bin), "--version"],
            version_regex=r"(\d+\.\d+\.\d+)",
            path_override=str(fake_bin),
        )
        status = check_tool(spec)
        assert status.found
        assert status.version == "1.2.3"
        assert status.path == str(fake_bin)

    def test_tool_found_version_no_match(self, tmp_path: Path) -> None:
        """If the version regex doesn't match, version should be '(unknown)'."""
        fake_bin = tmp_path / "faketool2"
        fake_bin.write_text("#!/bin/sh\necho 'no version here'\n")
        fake_bin.chmod(0o755)

        spec = ToolSpec(
            name="FakeTool2",
            binary="faketool2",
            version_cmd=[str(fake_bin)],
            version_regex=r"(\d+\.\d+\.\d+)",
            path_override=str(fake_bin),
        )
        status = check_tool(spec)
        assert status.found
        assert status.version == "(unknown)"

    def test_path_override_preferred(self, tmp_path: Path) -> None:
        """An explicit path_override should be used over shutil.which."""
        fake_bin = tmp_path / "override_tool"
        fake_bin.write_text("#!/bin/sh\necho 'v2.0.0'\n")
        fake_bin.chmod(0o755)

        spec = ToolSpec(
            name="OverrideTool",
            binary="override_tool",
            version_cmd=[str(fake_bin)],
            version_regex=r"v?(\d+\.\d+\.\d+)",
            path_override=str(fake_bin),
        )
        with patch("wavsaf.tools.shutil.which", return_value=None):
            status = check_tool(spec)
        assert status.found
        assert status.path == str(fake_bin)
        assert status.version == "2.0.0"


class TestGetArchitecture:
    """Architecture detection."""

    def test_returns_string(self) -> None:
        arch = get_architecture()
        assert isinstance(arch, str)
        assert len(arch) > 0

    def test_known_architecture(self) -> None:
        """On Apple Silicon or ARM64 Linux, arch should be arm64 or aarch64."""
        arch = get_architecture()
        # This test runs on both Mac and Kali; both are ARM64
        assert arch in ("arm64", "aarch64", "x86_64")
