"""Evaluation charts — matplotlib charts for the dissertation."""

from __future__ import annotations

import csv
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


def plot_prf_comparison(csv_path: Path, output_path: Path) -> None:
    """Grouped bar chart: precision/recall/F1 per configuration."""
    import matplotlib.pyplot as plt
    import numpy as np

    configs: list[str] = []
    precision: list[float] = []
    recall: list[float] = []
    f1: list[float] = []

    with open(csv_path) as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            configs.append(row["config"])
            precision.append(float(row["precision"]))
            recall.append(float(row["recall"]))
            f1.append(float(row["f1"]))

    x = np.arange(len(configs))
    width = 0.25

    fig, ax = plt.subplots(figsize=(10, 6))
    ax.bar(x - width, precision, width, label="Precision", color="#3b82f6")
    ax.bar(x, recall, width, label="Recall", color="#22c55e")
    ax.bar(x + width, f1, width, label="F1", color="#f59e0b")

    ax.set_xlabel("Configuration")
    ax.set_ylabel("Score")
    ax.set_title("Precision / Recall / F1 by Configuration")
    ax.set_xticks(x)
    ax.set_xticklabels(configs, rotation=45, ha="right")
    ax.legend()
    ax.set_ylim(0, 1.1)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(str(output_path), dpi=150)
    plt.close()
    logger.info("Chart saved: %s", output_path)


def plot_scan_duration(csv_path: Path, output_path: Path) -> None:
    """Bar chart of scan durations per configuration."""
    import matplotlib.pyplot as plt

    configs: list[str] = []
    durations: list[float] = []

    with open(csv_path) as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            configs.append(row.get("config", ""))
            durations.append(float(row.get("duration_seconds", 0)))

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.barh(configs, durations, color="#6366f1")
    ax.set_xlabel("Duration (seconds)")
    ax.set_title("Scan Duration by Configuration")

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(str(output_path), dpi=150)
    plt.close()
