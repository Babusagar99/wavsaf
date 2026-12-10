"""Shared test fixtures and configuration."""

from __future__ import annotations

from pathlib import Path

import pytest

# Root of the test fixtures directory
FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture()
def fixtures_dir() -> Path:
    """Return the path to test fixtures."""
    return FIXTURES_DIR
