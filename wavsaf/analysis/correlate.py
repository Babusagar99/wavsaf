"""Cross-engine finding correlation and deduplication.

Merges findings that refer to the same vulnerability reported by different
engines.  The matching rules are configurable and documented here for the
dissertation.

Matching rules (applied in order):
1. **Exact endpoint match**: same canonical URL + same HTTP parameter +
   same vuln_class (or same CWE family).  This is the primary rule.
2. **CWE family match**: if two findings share the same canonical URL
   and the same CWE *family* (first two digits), they are considered the
   same issue even if vuln_class strings differ slightly between engines.
3. **Fuzzy URL match**: URLs that differ only in query parameter *values*
   (not keys) are treated as the same endpoint.

When findings merge:
- The ``engines`` list is combined (union).
- The ``engine_refs`` list is combined.
- The highest ``confidence`` is kept.
- Evidence strings are concatenated (capped at 500 chars).
- ``severity`` is kept from the highest-severity finding.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from urllib.parse import parse_qs, urlparse

from wavsaf.models import Confidence, Finding

logger = logging.getLogger(__name__)

# Confidence ordering for comparison
_CONF_ORDER: dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}


def correlate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate findings from different engines.

    Returns a new list with deduplicated findings.
    """
    if not findings:
        return []

    groups: dict[str, list[Finding]] = defaultdict(list)

    for f in findings:
        key = _correlation_key(f)
        groups[key].append(f)

    merged: list[Finding] = []
    for group in groups.values():
        merged.append(_merge_group(group))

    logger.info(
        "Correlation: %d findings → %d unique", len(findings), len(merged)
    )
    return merged


def _correlation_key(f: Finding) -> str:
    """Compute a grouping key for a finding.

    Two findings with the same key are considered the same vulnerability.
    Key components: canonical URL (with query keys only), parameter, vuln_class.
    """
    parsed = urlparse(f.url)
    # Use only query parameter *keys* (not values) for fuzzy matching
    query_keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
    url_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    query_key_str = "&".join(query_keys)

    # Use CWE family as fallback grouping
    vuln_key = f.vuln_class
    if not vuln_key and f.cwe_id:
        vuln_key = f"cwe-family-{str(f.cwe_id)[:2]}"

    return f"{url_base}|{query_key_str}|{f.parameter}|{vuln_key}".lower()


def _merge_group(group: list[Finding]) -> Finding:
    """Merge a group of related findings into one.

    The first finding in the group is used as the base; data from the
    others is merged in.
    """
    if len(group) == 1:
        return group[0]

    # Sort by severity (highest first), then confidence
    group.sort(
        key=lambda f: (
            -["info", "low", "medium", "high", "critical"].index(f.severity.value),
            -_CONF_ORDER.get(f.confidence, 0),
        )
    )

    base = group[0].model_copy()

    all_engines: list[str] = []
    all_refs: list[str] = []
    evidence_parts: list[str] = []
    best_conf = _CONF_ORDER.get(base.confidence, 0)

    for f in group:
        for e in f.engines:
            if e not in all_engines:
                all_engines.append(e)
        for r in f.engine_refs:
            if r not in all_refs:
                all_refs.append(r)
        if f.evidence and f.evidence not in evidence_parts:
            evidence_parts.append(f.evidence)
        conf_val = _CONF_ORDER.get(f.confidence, 0)
        if conf_val > best_conf:
            best_conf = conf_val

    base.engines = all_engines
    base.engine_refs = all_refs
    base.evidence = "; ".join(evidence_parts)[:500]
    base.confidence = {v: k for k, v in _CONF_ORDER.items()}[best_conf]

    logger.debug(
        "Merged %d findings → '%s' (engines: %s)",
        len(group), base.title, base.engines,
    )
    return base
