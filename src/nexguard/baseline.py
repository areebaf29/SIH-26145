"""Evaluate a simple benign-traffic baseline against preassigned splits."""

import argparse
import json
from math import ceil
from pathlib import Path
from statistics import median
from typing import Literal

from pydantic import BaseModel, StrictBool

from nexguard.features import FeatureWindow

MEASUREMENTS = ("packet_count", "byte_count", "distinct_destination_ips",
                "distinct_destination_ports")


class LabeledWindow(BaseModel):
    window: FeatureWindow
    anomalous: StrictBool


def load_split(path: Path) -> list[LabeledWindow]:
    with path.open(encoding="utf-8") as source:
        rows = [LabeledWindow.model_validate_json(line) for line in source]
    if not rows:
        raise ValueError("every split must contain at least one labeled window")
    return rows


def evaluate(
    train: list[LabeledWindow], validation: list[LabeledWindow], test: list[LabeledWindow],
    *, holdout: Literal["time", "site"],
) -> dict:
    splits = (train, validation, test)
    for rows in splits:
        if not rows:
            raise ValueError("every split must contain at least one labeled window")
    windows = [[row.window for row in rows] for rows in splits]
    durations = set()
    seen = set()
    for split in windows:
        for window in split:
            duration = window.window_end - window.window_start
            durations.add(duration)
            key = (window.organization_id, window.site_id, window.source_id,
                   window.origin, window.observed_source_ip, window.window_start)
            if duration.total_seconds() <= 0 or key in seen:
                raise ValueError("windows must have positive duration and unique observation keys")
            seen.add(key)
            if any(getattr(window.features, field) < 0 for field in MEASUREMENTS):
                raise ValueError("feature counts must be nonnegative")
    if len(durations) != 1:
        raise ValueError("all splits must use the same window duration")
    if holdout == "time":
        for earlier, later in zip(windows, windows[1:]):
            if max(row.window_end for row in earlier) > min(row.window_start for row in later):
                raise ValueError("time splits must be disjoint and in train, validation, test order")
    else:
        sites = [{(row.organization_id, row.site_id) for row in split} for split in windows]
        if sites[0] & sites[1] or sites[0] & sites[2] or sites[1] & sites[2]:
            raise ValueError("site splits must use disjoint organization/site pairs")

    benign_train = [row.window.features for row in train if not row.anomalous]
    benign_validation = [row.window.features for row in validation if not row.anomalous]
    if not benign_train or not benign_validation:
        raise ValueError("train and validation each require benign windows")

    scales = {
        field: max(1, median(getattr(features, field) for features in benign_train))
        for field in MEASUREMENTS
    }

    def score(window: FeatureWindow) -> float:
        return max(getattr(window.features, field) / scale for field, scale in scales.items())

    scores = sorted(score(row.window) for row in validation if not row.anomalous)
    threshold = scores[ceil(0.95 * len(benign_validation)) - 1]
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for row in test:
        positive = score(row.window) > threshold
        outcome = {
            (True, True): "tp", (True, False): "fp",
            (False, True): "fn", (False, False): "tn",
        }[positive, row.anomalous]
        counts[outcome] += 1

    return {
        "baseline": "benign_median_ratio_v1", "holdout": holdout,
        "train_windows": len(train), "validation_windows": len(validation),
        "test_windows": len(test), "benign_train_windows": len(benign_train),
        "benign_validation_windows": len(benign_validation),
        "scales": scales, "threshold": threshold, "test_confusion_matrix": counts,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("train", "validation", "test"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--holdout", required=True, choices=("time", "site"))
    args = parser.parse_args()
    try:
        report = evaluate(load_split(args.train), load_split(args.validation),
                          load_split(args.test), holdout=args.holdout)
    except (ValueError, OSError) as error:
        parser.exit(2, f"Baseline evaluation failed: {error}\n")
    print(json.dumps(report, sort_keys=True))
    return 0
