"""Experiment runner — runs scan configurations and collects metrics.

For each target, runs each engine alone, WAVSAF without verification,
and WAVSAF with verification, N times.
"""

from __future__ import annotations

import asyncio
import csv
import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)

_EVAL_DIR = Path(__file__).resolve().parent


async def run_experiments(
    targets: list[str] | None = None,
    n_runs: int = 3,
    output_dir: Path | None = None,
) -> None:
    """Run all experiment configurations.

    This is designed to be run on Kali. One target at a time to fit memory.
    """
    from wavsaf.orchestrator import run_scan

    out_dir = output_dir or _EVAL_DIR / "results"
    out_dir.mkdir(parents=True, exist_ok=True)

    if targets is None:
        targets = [
            "http://127.0.0.1:3000",  # Juice Shop
            "http://127.0.0.1:4280",  # DVWA
            "http://127.0.0.1:8080",  # WebGoat
        ]

    engines = ["zap", "nuclei", "wapiti", "nikto"]
    configs = []

    # Single engine configs
    for engine in engines:
        configs.append({"name": f"single-{engine}", "engines": [engine], "verify": False})

    # All engines, no verify
    configs.append({"name": "wavsaf-no-verify", "engines": engines, "verify": False})

    # All engines, with verify
    configs.append({"name": "wavsaf-verified", "engines": engines, "verify": True})

    results_file = out_dir / "experiment_results.csv"
    with open(results_file, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "target", "config", "run", "duration_seconds",
            "finding_count", "verified_count", "suppressed_count",
        ])

        for target in targets:
            logger.info("=== Target: %s ===", target)
            for config in configs:
                for run_num in range(1, n_runs + 1):
                    logger.info(
                        "  Config: %s, Run %d/%d",
                        config["name"], run_num, n_runs,
                    )
                    start = time.time()
                    try:
                        scan = await run_scan(
                            target=target,
                            profile_name="full",
                            engine_names=config["engines"],  # type: ignore[arg-type]
                            verify=config["verify"],  # type: ignore[arg-type]
                        )
                        duration = time.time() - start
                        verified = sum(
                            1 for f in scan.findings if f.verification.value == "verified"
                        )
                        suppressed = sum(
                            1 for f in scan.findings if f.verification.value == "suppressed"
                        )
                        writer.writerow([
                            target, config["name"], run_num,
                            f"{duration:.1f}",
                            len(scan.findings), verified, suppressed,
                        ])
                        fh.flush()
                    except Exception as exc:  # noqa: BLE001
                        duration = time.time() - start
                        logger.error("  Run failed: %s", exc)
                        writer.writerow([
                            target, config["name"], run_num,
                            f"{duration:.1f}", 0, 0, 0,
                        ])

    logger.info("Results saved to %s", results_file)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_experiments())
