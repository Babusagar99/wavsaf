"""CWE → OWASP Top 10:2025 mapping.

Loads the mapping from ``config/owasp2025_cwe.yaml`` and provides
a lookup function.  CWEs not in the mapping return ``"Unmapped"``.
Source: https://owasp.org/Top10/2025/
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

_CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"
_DEFAULT_MAPPING_PATH = _CONFIG_DIR / "owasp2025_cwe.yaml"

# Cache: CWE ID → OWASP category code (e.g. 79 → "A03")
_cwe_to_owasp: dict[int, str] = {}
_category_names: dict[str, str] = {}
_loaded = False


def _load_mapping(path: Path | None = None) -> None:
    """Load the CWE → OWASP mapping from YAML."""
    global _cwe_to_owasp, _category_names, _loaded  # noqa: PLW0603
    p = path or _DEFAULT_MAPPING_PATH
    with open(p) as fh:
        data = yaml.safe_load(fh)

    mapping = data.get("owasp_2025", {})
    _cwe_to_owasp = {}
    _category_names = {}

    for category_code, category_data in mapping.items():
        if not isinstance(category_data, dict):
            continue
        _category_names[category_code] = str(category_data.get("name", ""))
        for cwe_id in category_data.get("cwes", []):
            _cwe_to_owasp[int(cwe_id)] = str(category_code)

    _loaded = True
    logger.debug("Loaded OWASP 2025 mapping: %d CWEs → %d categories",
                 len(_cwe_to_owasp), len(_category_names))


def map_cwe_to_owasp(cwe_id: int | None) -> str:
    """Return the OWASP Top 10:2025 category for a CWE ID.

    Returns ``"Unmapped"`` if the CWE is not in the mapping or is None.
    """
    if not _loaded:
        _load_mapping()
    if cwe_id is None:
        return "Unmapped"
    return _cwe_to_owasp.get(cwe_id, "Unmapped")


def get_category_name(code: str) -> str:
    """Return the full name for an OWASP category code (e.g. 'A03')."""
    if not _loaded:
        _load_mapping()
    return _category_names.get(code, code)


def all_categories() -> dict[str, str]:
    """Return all OWASP 2025 category codes and their names."""
    if not _loaded:
        _load_mapping()
    return dict(_category_names)
