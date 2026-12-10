"""Locate scanner binaries and check their versions.

Tool paths are read from ``config/tools.yaml``, falling back to ``PATH``.
No hard-coded paths to /usr/bin, /opt/homebrew etc.
"""

from __future__ import annotations

import logging
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
_DEFAULT_TOOLS_YAML = _CONFIG_DIR / "tools.yaml"


@dataclass
class ToolStatus:
    """Result of checking a single tool."""

    name: str
    found: bool = False
    path: str = ""
    version: str = ""
    error: str = ""


@dataclass
class ToolSpec:
    """Specification for a single tool read from tools.yaml."""

    name: str
    binary: str = ""
    version_cmd: list[str] = field(default_factory=list)
    version_regex: str = ""
    # Optional explicit path override from tools.yaml
    path_override: str = ""


def _load_specs(tools_yaml: Path | None = None) -> list[ToolSpec]:
    """Parse tools.yaml into a list of ToolSpec."""
    path = tools_yaml or _DEFAULT_TOOLS_YAML
    with open(path) as fh:
        data = yaml.safe_load(fh)
    specs: list[ToolSpec] = []
    for entry in data.get("tools", []):
        specs.append(
            ToolSpec(
                name=entry["name"],
                binary=entry["binary"],
                version_cmd=entry.get("version_cmd", [entry["binary"], "--version"]),
                version_regex=entry.get("version_regex", r"([\d]+\.[\d]+[\w.-]*)"),
                path_override=entry.get("path", ""),
            )
        )
    return specs


def check_tool(spec: ToolSpec) -> ToolStatus:
    """Locate a single tool binary and extract its version string."""
    status = ToolStatus(name=spec.name)

    # 1. Try explicit path from tools.yaml, then shutil.which
    binary_path: str | None = None
    if spec.path_override:
        candidate = Path(spec.path_override)
        if candidate.is_file():
            binary_path = str(candidate)
    if binary_path is None:
        binary_path = shutil.which(spec.binary)

    if binary_path is None:
        status.error = f"Binary '{spec.binary}' not found on PATH"
        return status

    status.found = True
    status.path = binary_path

    # 2. Run version command
    cmd = list(spec.version_cmd)
    # Replace the binary placeholder with the resolved path
    cmd[0] = binary_path
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = result.stdout + result.stderr
        match = re.search(spec.version_regex, output)
        if match:
            status.version = match.group(1)
        else:
            status.version = "(unknown)"
            status.error = f"Version regex did not match output: {output[:200]}"
    except FileNotFoundError:
        status.found = False
        status.error = f"Binary '{binary_path}' disappeared before version check"
    except subprocess.TimeoutExpired:
        status.error = "Version command timed out"
    except OSError as exc:
        status.error = f"OS error running version command: {exc}"

    return status


def check_all_tools(tools_yaml: Path | None = None) -> list[ToolStatus]:
    """Check every tool defined in tools.yaml."""
    specs = _load_specs(tools_yaml)
    return [check_tool(spec) for spec in specs]


def get_architecture() -> str:
    """Return the CPU architecture string (e.g. 'arm64', 'aarch64', 'x86_64')."""
    return platform.machine()
