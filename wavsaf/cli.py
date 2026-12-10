"""WAVSAF CLI — Typer application with all commands.

Entry point is the ``app`` object, registered as ``wavsaf`` in pyproject.toml.
"""

from __future__ import annotations

import asyncio
import logging
import platform
import sys
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.table import Table

from wavsaf.guard import TargetGuard
from wavsaf.tools import check_all_tools, get_architecture

logger = logging.getLogger(__name__)
console = Console()

app = typer.Typer(
    name="wavsaf",
    help="WAVSAF — Web Application Vulnerability Scanning and Assessment Framework",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """WAVSAF — Web Application Vulnerability Scanning and Assessment Framework."""
    # Load .env file if present (ZAP_API_KEY, DATABASE_URL, etc.)
    import os
    env_path = Path.cwd() / ".env"
    if env_path.exists():
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    os.environ.setdefault(key.strip(), value.strip())


# ── Lab sub-commands ──────────────────────────────────────────────────

lab_app = typer.Typer(help="Manage lab targets (Docker Compose)")
app.add_typer(lab_app, name="lab")


@lab_app.command("up")
def lab_up() -> None:
    """Start lab targets."""
    from wavsaf.lab import lab_up as _lab_up
    console.print("[bold]Starting lab targets…[/]")
    try:
        output = _lab_up()
        console.print(output)
        console.print("[green]✔ Lab targets started[/]")

        # Wait for targets
        from wavsaf.lab import wait_for_targets
        console.print("Waiting for targets to respond…")
        results = asyncio.run(wait_for_targets(timeout=90))
        for name, ready in results.items():
            status = "[green]ready[/]" if ready else "[red]not ready[/]"
            console.print(f"  {name}: {status}")
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Failed: {exc}[/]")
        raise typer.Exit(1) from None


@lab_app.command("down")
def lab_down() -> None:
    """Stop lab targets."""
    from wavsaf.lab import lab_down as _lab_down
    try:
        output = _lab_down()
        console.print(output)
        console.print("[green]✔ Lab targets stopped[/]")
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Failed: {exc}[/]")


@lab_app.command("status")
def lab_status() -> None:
    """Show lab target status."""
    from wavsaf.lab import lab_status as _lab_status
    statuses = _lab_status()
    table = Table(show_header=True)
    table.add_column("Target")
    table.add_column("URL")
    table.add_column("Container")
    table.add_column("Reachable")
    for s in statuses:
        table.add_row(s["name"], s["url"], s["container_status"], s["reachable"])
    console.print(table)


# ── Doctor ────────────────────────────────────────────────────────────

_TARGET_URLS: list[tuple[str, str]] = [
    ("Juice Shop", "http://127.0.0.1:3000"),
    ("DVWA", "http://127.0.0.1:4280"),
    ("WebGoat", "http://127.0.0.1:8080"),
]


def _zap_api_url() -> str:
    """Build ZAP API version URL with the API key from env."""
    import os
    key = os.environ.get("ZAP_API_KEY", "")
    base = "http://127.0.0.1:8090/JSON/core/view/version/"
    return f"{base}?apikey={key}" if key else base


def _check_reachable(url: str, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=True)
        return True, f"HTTP {resp.status_code}"
    except httpx.ConnectError:
        return False, "connection refused"
    except httpx.TimeoutException:
        return False, "timeout"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


@app.command()
def doctor() -> None:
    """Check system readiness: tools, architecture, targets and ZAP API."""
    console.rule("[bold blue]WAVSAF Doctor")
    arch = get_architecture()
    console.print(f"[bold]OS:[/]        {platform.system()} {platform.release()}")
    console.print(f"[bold]Arch:[/]      {arch}")
    console.print(f"[bold]Python:[/]    {sys.version}")
    console.print()

    console.rule("[bold]Scanner Tools")
    tool_table = Table(show_header=True)
    tool_table.add_column("Tool")
    tool_table.add_column("Found")
    tool_table.add_column("Path")
    tool_table.add_column("Version")
    tool_table.add_column("Note")
    for ts in check_all_tools():
        found_str = "[green]✔[/]" if ts.found else "[red]✘[/]"
        tool_table.add_row(ts.name, found_str, ts.path or "—", ts.version or "—", ts.error or "")
    console.print(tool_table)
    console.print()

    console.rule("[bold]ZAP API")
    zap_url = _zap_api_url()
    zap_ok, zap_detail = _check_reachable(zap_url)
    if zap_ok:
        console.print(f"[green]ZAP API reachable[/] ({zap_detail})")
    else:
        console.print(
            f"[yellow]ZAP API not reachable[/] ({zap_detail})"
        )
    console.print()

    console.rule("[bold]Lab Targets")
    guard = TargetGuard()
    target_table = Table(show_header=True)
    target_table.add_column("Target")
    target_table.add_column("URL")
    target_table.add_column("Reachable")
    target_table.add_column("Detail")
    for name, url in _TARGET_URLS:
        try:
            guard.check(url)
        except Exception:  # noqa: BLE001
            target_table.add_row(name, url, "[red]BLOCKED[/]", "not on allow-list")
            continue
        reachable, detail = _check_reachable(url)
        status = "[green]✔[/]" if reachable else "[yellow]✘[/]"
        target_table.add_row(name, url, status, detail)
    console.print(target_table)
    console.print()
    console.print(
        "[dim]On the development Mac, tools missing and targets unreachable"
        " is expected.[/]"
    )


# ── Scan commands ─────────────────────────────────────────────────────

@app.command()
def scan(
    target: str = typer.Option(..., help="Target URL to scan"),
    profile: str = typer.Option("full", help="Scan profile (quick/full/api)"),
    engines: str = typer.Option("", help="Comma-separated engine names"),
    no_verify: bool = typer.Option(False, "--no-verify", help="Skip verification"),
) -> None:
    """Run a vulnerability scan against a target."""
    from wavsaf.orchestrator import run_scan as _run_scan

    engine_list = [e.strip() for e in engines.split(",") if e.strip()] or None
    console.print(f"[bold]Starting scan:[/] {target} (profile={profile})")

    result = asyncio.run(
        _run_scan(
            target=target,
            profile_name=profile,
            engine_names=engine_list,
            verify=not no_verify,
        )
    )

    console.print(f"\n[bold green]Scan complete:[/] {result.id}")
    console.print(f"  Findings: {result.finding_count}")
    console.print(f"  Severity: {result.severity_counts}")
    for er in result.engine_runs:
        status_color = "green" if er.status.value == "completed" else "red"
        console.print(
            f"  [{status_color}]{er.engine}[/]: {er.status.value}"
            f" ({er.finding_count} findings)"
        )


# ── Scans management ─────────────────────────────────────────────────

scans_app = typer.Typer(help="Manage stored scans")
app.add_typer(scans_app, name="scans")


@scans_app.command("list")
def scans_list() -> None:
    """List all stored scans."""
    from wavsaf.storage.db import get_session_factory, init_db
    from wavsaf.storage.repository import ScanRepository

    init_db()
    factory = get_session_factory()
    with factory() as session:
        repo = ScanRepository(session)
        scans = repo.list_scans()

    if not scans:
        console.print("[dim]No scans found.[/]")
        return

    table = Table(show_header=True)
    table.add_column("ID")
    table.add_column("Target")
    table.add_column("Profile")
    table.add_column("Started")
    table.add_column("Findings")
    for s in scans:
        table.add_row(
            s.id, s.target, s.profile,
            s.started.strftime("%Y-%m-%d %H:%M") if s.started else "—",
            str(s.finding_count),
        )
    console.print(table)


@scans_app.command("show")
def scans_show(scan_id: str = typer.Argument(..., help="Scan ID")) -> None:
    """Show details of a specific scan."""
    from wavsaf.storage.db import get_session_factory, init_db
    from wavsaf.storage.repository import ScanRepository

    init_db()
    factory = get_session_factory()
    with factory() as session:
        repo = ScanRepository(session)
        s = repo.get_scan(scan_id)

    if not s:
        console.print(f"[red]Scan {scan_id} not found.[/]")
        raise typer.Exit(1)

    console.rule(f"[bold]Scan {s.id}")
    console.print(f"Target: {s.target}")
    console.print(f"Profile: {s.profile}")
    console.print(f"Started: {s.started}")
    console.print(f"Finished: {s.finished}")
    console.print(f"Findings: {s.finding_count}")
    console.print(f"Severity: {s.severity_counts}")
    console.print()

    for f in s.findings:
        sev_color = {
            "critical": "red", "high": "bright_red",
            "medium": "yellow", "low": "blue", "info": "dim",
        }.get(f.severity.value, "white")
        console.print(
            f"  [{sev_color}]{f.severity.value.upper():8s}[/] "
            f"{f.title} — {f.url} "
            f"(engines: {', '.join(f.engines)}, "
            f"verify: {f.verification.value})"
        )


@app.command()
def diff(
    scan_a: str = typer.Argument(..., help="First scan ID"),
    scan_b: str = typer.Argument(..., help="Second scan ID"),
) -> None:
    """Compare two scans: new, fixed, recurring findings."""
    from wavsaf.storage.db import get_session_factory, init_db
    from wavsaf.storage.repository import ScanRepository

    init_db()
    factory = get_session_factory()
    with factory() as session:
        repo = ScanRepository(session)
        result = repo.diff_scans(scan_a, scan_b)

    console.rule("[bold]New findings (in B, not in A)")
    for f in result["new"]:
        console.print(f"  [green]+[/] {f.title} — {f.url}")

    console.rule("[bold]Fixed findings (in A, not in B)")
    for f in result["fixed"]:
        console.print(f"  [red]-[/] {f.title} — {f.url}")

    console.rule("[bold]Recurring findings")
    for f in result["recurring"]:
        console.print(f"  [dim]=[/] {f.title} — {f.url}")

    console.print(
        f"\n[bold]Summary:[/] {len(result['new'])} new, "
        f"{len(result['fixed'])} fixed, "
        f"{len(result['recurring'])} recurring"
    )


# ── Report ────────────────────────────────────────────────────────────

@app.command()
def report(
    scan_id: str = typer.Argument(..., help="Scan ID"),
    fmt: str = typer.Option("html", "--format", help="html, pdf, or json"),
    output_dir: str = typer.Option("reports", help="Output directory"),
) -> None:
    """Generate a scan report."""
    from wavsaf.reporting.render import generate_report
    from wavsaf.storage.db import get_session_factory, init_db
    from wavsaf.storage.repository import ScanRepository

    init_db()
    factory = get_session_factory()
    with factory() as session:
        repo = ScanRepository(session)
        s = repo.get_scan(scan_id)

    if not s:
        console.print(f"[red]Scan {scan_id} not found.[/]")
        raise typer.Exit(1)

    path = generate_report(s, fmt=fmt, output_dir=Path(output_dir))
    console.print(f"[green]Report generated:[/] {path}")


# ── Dashboard ─────────────────────────────────────────────────────────

@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8000, help="Port"),
) -> None:
    """Start the web dashboard (127.0.0.1 only)."""
    if host != "127.0.0.1":
        console.print("[red]Safety: dashboard must bind to 127.0.0.1[/]")
        raise typer.Exit(1)

    import uvicorn
    console.print(f"[bold]Starting dashboard at http://{host}:{port}[/]")
    uvicorn.run("wavsaf.dashboard.app:app", host=host, port=port, reload=False)
