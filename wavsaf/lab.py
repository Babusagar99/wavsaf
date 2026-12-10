"""Lab target management — Docker Compose wrapper.

Provides ``lab_up``, ``lab_down``, and ``lab_status`` functions used by
the CLI's ``wavsaf lab`` subcommands.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

_COMPOSE_FILE = Path(__file__).resolve().parent.parent / "docker-compose.targets.yml"

_TARGETS: list[tuple[str, str]] = [
    ("Juice Shop", "http://127.0.0.1:3000"),
    ("DVWA", "http://127.0.0.1:4280"),
    ("WebGoat", "http://127.0.0.1:8080"),
]


def _compose_cmd(*args: str) -> list[str]:
    """Build a docker compose command list."""
    return ["docker", "compose", "-f", str(_COMPOSE_FILE), *args]


def lab_up() -> str:
    """Start lab targets via ``docker compose up -d``."""
    result = subprocess.run(
        _compose_cmd("up", "-d"),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker compose up failed:\n{result.stderr}")
    return result.stdout + result.stderr


def lab_down() -> str:
    """Stop lab targets via ``docker compose down``."""
    result = subprocess.run(
        _compose_cmd("down"),
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker compose down failed:\n{result.stderr}")
    return result.stdout + result.stderr


def lab_status() -> list[dict[str, str]]:
    """Return the status of each lab target container.

    Returns a list of dicts with keys: name, url, container_status, reachable.
    """
    # Get container statuses
    result = subprocess.run(
        _compose_cmd("ps", "--format", "json"),
        capture_output=True,
        text=True,
        timeout=30,
    )
    container_info: dict[str, str] = {}
    if result.returncode == 0 and result.stdout.strip():
        import json

        for line in result.stdout.strip().splitlines():
            try:
                data = json.loads(line)
                name = data.get("Name", data.get("Service", ""))
                state = data.get("State", data.get("Status", "unknown"))
                container_info[name] = state
            except json.JSONDecodeError:
                continue

    statuses: list[dict[str, str]] = []
    for name, url in _TARGETS:
        container_key = f"wavsaf-{name.lower().replace(' ', '-')}"
        c_status = container_info.get(container_key, "not running")

        # Check reachability
        try:
            resp = httpx.get(url, timeout=3.0, follow_redirects=True)
            reachable = f"HTTP {resp.status_code}"
        except Exception:  # noqa: BLE001
            reachable = "unreachable"

        statuses.append(
            {
                "name": name,
                "url": url,
                "container_status": c_status,
                "reachable": reachable,
            }
        )
    return statuses


async def wait_for_targets(timeout: float = 120.0) -> dict[str, bool]:
    """Wait for all lab targets to respond with HTTP.

    Returns a mapping of target name → reachable (True/False).
    """
    results: dict[str, bool] = {}

    async def _wait_one(name: str, url: str) -> None:
        deadline = asyncio.get_event_loop().time() + timeout
        async with httpx.AsyncClient() as client:
            while asyncio.get_event_loop().time() < deadline:
                try:
                    resp = await client.get(url, timeout=5.0, follow_redirects=True)
                    if resp.status_code < 500:
                        results[name] = True
                        logger.info("%s is ready at %s", name, url)
                        return
                except Exception:  # noqa: BLE001
                    pass
                await asyncio.sleep(2.0)
        results[name] = False
        logger.warning("%s did not become ready within %.0fs", name, timeout)

    await asyncio.gather(*[_wait_one(n, u) for n, u in _TARGETS])
    return results
