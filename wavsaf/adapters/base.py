"""Abstract base class for engine adapters.

Every scanner adapter inherits from :class:`EngineAdapter` and implements
the ``run`` method.  The base class enforces the allow-list check before
any traffic is sent.
"""

from __future__ import annotations

import abc
import logging
from typing import TYPE_CHECKING

from wavsaf.guard import TargetGuard

if TYPE_CHECKING:
    from pathlib import Path

    from wavsaf.models import Finding

logger = logging.getLogger(__name__)


class EngineAdapter(abc.ABC):
    """Base class for all DAST engine adapters.

    Parameters
    ----------
    guard:
        The target guard to validate URLs before scanning.
    """

    def __init__(self, guard: TargetGuard | None = None) -> None:
        self.guard = guard or TargetGuard()

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Short engine name (e.g. 'zap', 'nuclei')."""

    @abc.abstractmethod
    async def version(self) -> str:
        """Return the engine's version string."""

    @abc.abstractmethod
    async def run(
        self,
        target: str,
        scan_id: str,
        out_dir: Path,
        *,
        rate_limit: int = 10,
        timeout: int = 1800,
        extra: dict[str, object] | None = None,
    ) -> list[Finding]:
        """Execute the scan and return normalised findings.

        Parameters
        ----------
        target:
            The URL to scan (must be on the allow-list).
        scan_id:
            Unique scan identifier for file organisation.
        out_dir:
            Directory under ``runs/<scan_id>/raw/<engine>/`` for raw output.
        rate_limit:
            Maximum requests per second (engine-specific interpretation).
        timeout:
            Maximum scan duration in seconds.
        extra:
            Profile-specific options (e.g. ``ajax_spider``, ``cookie``).
        """

    def _check_target(self, target: str) -> None:
        """Validate the target URL against the allow-list.

        Must be called at the start of every ``run()`` implementation.
        Raises :class:`TargetNotAllowedError` if the target is blocked.
        """
        self.guard.check(target)
        logger.info("[%s] Target allowed: %s", self.name, target)
