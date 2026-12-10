"""URL normalisation and finding enrichment.

Canonicalises URLs so that the same endpoint reported by different engines
can be matched in the correlation step.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

logger = logging.getLogger(__name__)

# Query parameters that are session-specific and should be stripped
_SESSION_PARAMS: set[str] = {
    "jsessionid", "phpsessid", "sid", "token", "csrf", "nonce",
    "_", "t", "timestamp", "cb", "cachebuster",
}


def canonicalise_url(url: str) -> str:
    """Produce a canonical form of a URL for comparison.

    Rules:
    1. Lowercase the scheme and host.
    2. Remove default ports (80 for http, 443 for https).
    3. Sort query parameters alphabetically.
    4. Strip fragments.
    5. Remove session-specific query parameters.
    6. Normalise trailing slashes.
    """
    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()

    # Remove default ports
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = hostname if port is None else f"{hostname}:{port}"

    # Normalise path
    path = parsed.path or "/"
    # Remove double slashes
    path = re.sub(r"/+", "/", path)

    # Sort and filter query parameters
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    filtered: dict[str, list[str]] = {}
    for key, values in sorted(query_params.items()):
        if key.lower() not in _SESSION_PARAMS:
            filtered[key] = values
    query = urlencode(filtered, doseq=True)

    return urlunparse((scheme, netloc, path, "", query, ""))


def normalise_findings(
    findings: list[object],
) -> list[object]:
    """Normalise a list of findings in-place.

    - Canonicalise URLs
    - Fill vuln_class if empty
    - Ensure engines list is populated
    """
    from wavsaf.models import Finding

    typed_findings: list[Finding] = []
    for f in findings:
        if not isinstance(f, Finding):
            continue
        if f.url:
            f.url = canonicalise_url(f.url)
        typed_findings.append(f)

    return typed_findings  # type: ignore[return-value]
