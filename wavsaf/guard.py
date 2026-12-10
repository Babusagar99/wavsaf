"""Target allow-list guard.

Safety rule #1 from AGENTS.md: every component that sends traffic calls the
guard first.  Any host/port not on the allow-list raises TargetNotAllowedError
and the scan stops.

The default allow-list permits only 127.0.0.1 and localhost.
"""

from __future__ import annotations

import logging
import socket
from pathlib import Path
from urllib.parse import urlparse

import yaml

logger = logging.getLogger(__name__)

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
_DEFAULT_ALLOWLIST = _CONFIG_DIR / "allowlist.yaml"

# Ports implied when none is given in the URL
_IMPLICIT_PORTS: dict[str, int] = {"http": 80, "https": 443}


class TargetNotAllowedError(Exception):
    """Raised when a target URL is not on the allow-list."""


class TargetGuard:
    """Validates URLs against a YAML allow-list before any traffic is sent.

    Parameters
    ----------
    allowlist_path:
        Path to the YAML file.  Falls back to ``config/allowlist.yaml``.
    """

    def __init__(self, allowlist_path: Path | None = None) -> None:
        path = allowlist_path or _DEFAULT_ALLOWLIST
        with open(path) as fh:
            data = yaml.safe_load(fh)
        raw_entries: list[dict[str, object]] = data.get("allowed_targets", [])
        self._allowed: set[tuple[str, int]] = set()
        for entry in raw_entries:
            host = str(entry["host"])
            raw_ports = entry.get("ports", [])
            if isinstance(raw_ports, int):
                port_list = [raw_ports]
            elif isinstance(raw_ports, list):
                port_list = [int(p) for p in raw_ports]
            else:
                port_list = []
            for port in port_list:
                self._allowed.add((host, port))
        logger.debug("Allow-list loaded: %s", self._allowed)

    # ------------------------------------------------------------------
    def check(self, url: str) -> None:
        """Raise :class:`TargetNotAllowedError` if *url* is not allowed.

        Resolution logic:
        1. Parse the URL to extract host and port.
        2. If no port is specified, use the default for the scheme (80/443).
        3. Resolve the hostname to an IP address.
        4. Check both the original hostname and the resolved IP against the
           allow-list.
        """
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        port = parsed.port
        if port is None:
            port = _IMPLICIT_PORTS.get(parsed.scheme, 80)

        # Direct match on the given hostname
        if (hostname, port) in self._allowed:
            logger.debug("Allowed (direct): %s:%d", hostname, port)
            return

        # Resolve hostname → IP and check again
        try:
            resolved_ip = socket.gethostbyname(hostname)
        except socket.gaierror:
            raise TargetNotAllowedError(
                f"Cannot resolve hostname '{hostname}' from URL '{url}'"
            ) from None

        if (resolved_ip, port) in self._allowed:
            logger.debug("Allowed (resolved %s → %s): port %d", hostname, resolved_ip, port)
            return

        raise TargetNotAllowedError(
            f"Target not on allow-list: host={hostname} (resolved={resolved_ip}), "
            f"port={port}.  Add it to config/allowlist.yaml to permit scanning."
        )
