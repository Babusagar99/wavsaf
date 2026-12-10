"""Report generation — HTML, PDF and JSON formats.

Uses Jinja2 templates and WeasyPrint for PDF rendering.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from wavsaf.models import Scan, Severity, Verification

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _prepare_report_data(scan: Scan) -> dict[str, object]:
    """Prepare the data dict for report templates."""
    active_findings = [
        f for f in scan.findings if f.verification != Verification.SUPPRESSED
    ]
    suppressed = [
        f for f in scan.findings if f.verification == Verification.SUPPRESSED
    ]

    severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
    owasp_counts: dict[str, int] = {}
    for f in active_findings:
        severity_counts[f.severity.value] += 1
        cat = f.owasp_2025
        owasp_counts[cat] = owasp_counts.get(cat, 0) + 1

    return {
        "scan": scan,
        "findings": active_findings,
        "suppressed": suppressed,
        "severity_counts": severity_counts,
        "owasp_counts": owasp_counts,
        "total_findings": len(active_findings),
        "critical_high": severity_counts.get("critical", 0) + severity_counts.get("high", 0),
    }


def render_html(scan: Scan) -> str:
    """Render the HTML report as a string."""
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,
    )
    template = env.get_template("report.html.j2")
    data = _prepare_report_data(scan)
    return template.render(**data)


def render_pdf(scan: Scan, output_path: Path) -> Path:
    """Render the report as a PDF file using WeasyPrint."""
    html_content = render_html(scan)
    try:
        from weasyprint import HTML
        HTML(string=html_content).write_pdf(str(output_path))
        logger.info("PDF report saved to %s", output_path)
    except ImportError:
        logger.error(
            "WeasyPrint not available. Install system deps: "
            "libpango1.0-dev libcairo2-dev (Kali) or brew install pango (Mac)"
        )
        raise
    return output_path


def render_json(scan: Scan) -> str:
    """Render the report as JSON matching the Finding schema."""
    findings_data = [f.model_dump(mode="json") for f in scan.findings]
    report = {
        "scan": {
            "id": scan.id,
            "target": scan.target,
            "profile": scan.profile,
            "started": scan.started.isoformat() if scan.started else None,
            "finished": scan.finished.isoformat() if scan.finished else None,
        },
        "findings": findings_data,
        "summary": {
            "total": len(scan.findings),
            "severity_counts": scan.severity_counts,
        },
    }
    return json.dumps(report, indent=2, default=str)


def generate_report(
    scan: Scan,
    fmt: str = "html",
    output_dir: Path | None = None,
) -> Path:
    """Generate a report in the specified format.

    Parameters
    ----------
    scan:
        The scan to report on.
    fmt:
        One of 'html', 'pdf', 'json'.
    output_dir:
        Directory to write the report to.  Defaults to ``reports/``.
    """
    out_dir = output_dir or Path("reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    if fmt == "html":
        content = render_html(scan)
        path = out_dir / f"report_{scan.id}.html"
        path.write_text(content)
    elif fmt == "pdf":
        path = out_dir / f"report_{scan.id}.pdf"
        render_pdf(scan, path)
    elif fmt == "json":
        content = render_json(scan)
        path = out_dir / f"report_{scan.id}.json"
        path.write_text(content)
    else:
        raise ValueError(f"Unknown format: {fmt}")

    logger.info("Report generated: %s", path)
    return path
