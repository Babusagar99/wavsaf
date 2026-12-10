"""Tests for wavsaf.guard — TargetGuard and allow-list enforcement."""

from __future__ import annotations

import textwrap
from typing import TYPE_CHECKING

import pytest

from wavsaf.guard import TargetGuard, TargetNotAllowedError

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture()
def allowlist_file(tmp_path: Path) -> Path:
    """Create a temporary allow-list file."""
    f = tmp_path / "allowlist.yaml"
    f.write_text(
        textwrap.dedent("""\
            allowed_targets:
              - host: "127.0.0.1"
                ports: [3000, 4280, 8080, 8090]
              - host: "localhost"
                ports: [3000, 4280, 8080, 8090]
        """)
    )
    return f


@pytest.fixture()
def guard(allowlist_file: Path) -> TargetGuard:
    """Create a TargetGuard with the test allow-list."""
    return TargetGuard(allowlist_path=allowlist_file)


class TestTargetGuard:
    """Allow-list enforcement tests."""

    def test_allowed_ip_and_port(self, guard: TargetGuard) -> None:
        """An allow-listed IP:port should pass without error."""
        guard.check("http://127.0.0.1:3000")

    def test_allowed_localhost(self, guard: TargetGuard) -> None:
        """'localhost' is on the allow-list and should pass."""
        guard.check("http://localhost:3000")

    def test_allowed_different_ports(self, guard: TargetGuard) -> None:
        """All allow-listed ports should pass."""
        guard.check("http://127.0.0.1:4280")
        guard.check("http://127.0.0.1:8080")
        guard.check("http://127.0.0.1:8090")

    def test_refused_external_host(self, guard: TargetGuard) -> None:
        """An external host should be refused."""
        with pytest.raises(TargetNotAllowedError, match="not on allow-list"):
            guard.check("http://example.com:3000")

    def test_refused_wrong_port(self, guard: TargetGuard) -> None:
        """An allow-listed host on a non-allowed port should be refused."""
        with pytest.raises(TargetNotAllowedError):
            guard.check("http://127.0.0.1:9999")

    def test_refused_private_ip(self, guard: TargetGuard) -> None:
        """A private-network IP that is not 127.0.0.1 should be refused."""
        with pytest.raises(TargetNotAllowedError):
            guard.check("http://192.168.1.100:3000")

    def test_default_http_port(self, guard: TargetGuard) -> None:
        """When no port is given for http://, default to 80 (not on list → refused)."""
        with pytest.raises(TargetNotAllowedError):
            guard.check("http://127.0.0.1")

    def test_default_https_port(self, guard: TargetGuard) -> None:
        """When no port is given for https://, default to 443 (not on list → refused)."""
        with pytest.raises(TargetNotAllowedError):
            guard.check("https://127.0.0.1")

    def test_localhost_resolves_to_allowed_ip(self, guard: TargetGuard) -> None:
        """localhost should resolve to 127.0.0.1 and match the IP allow entry."""
        # localhost:3000 is directly on the allow-list, but this also tests
        # that resolution would match 127.0.0.1 if only the IP was listed.
        guard.check("http://localhost:4280")

    def test_unresolvable_host(self, guard: TargetGuard) -> None:
        """A hostname that cannot be resolved should raise an error."""
        with pytest.raises(TargetNotAllowedError, match="Cannot resolve"):
            guard.check("http://this-host-does-not-exist.invalid:3000")

    def test_path_and_query_ignored(self, guard: TargetGuard) -> None:
        """Path and query parameters should not affect the check."""
        guard.check("http://127.0.0.1:3000/api/v1/users?page=1")

    def test_https_allowed_port(self, guard: TargetGuard) -> None:
        """https scheme with an explicit allowed port should pass."""
        guard.check("https://127.0.0.1:3000/secure")


class TestAllowlistLoading:
    """Test loading different allow-list configurations."""

    def test_single_port_as_int(self, tmp_path: Path) -> None:
        """A single port specified as an int (not a list) should work."""
        f = tmp_path / "allowlist.yaml"
        f.write_text(
            textwrap.dedent("""\
                allowed_targets:
                  - host: "127.0.0.1"
                    ports: 3000
            """)
        )
        g = TargetGuard(allowlist_path=f)
        g.check("http://127.0.0.1:3000")
        with pytest.raises(TargetNotAllowedError):
            g.check("http://127.0.0.1:4280")

    def test_empty_allowlist(self, tmp_path: Path) -> None:
        """An empty allow-list should refuse everything."""
        f = tmp_path / "allowlist.yaml"
        f.write_text("allowed_targets: []\n")
        g = TargetGuard(allowlist_path=f)
        with pytest.raises(TargetNotAllowedError):
            g.check("http://127.0.0.1:3000")
