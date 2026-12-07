"""Compare frozen detectors on one continuously monitored, independently labeled sensor interval."""

import argparse
import json
import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from nexguard.features import window_start
from nexguard.shadow import FrozenBaseline, LogisticCandidate, load_artifact, load_boosted, read_windows, score_windows


def evaluate(features, models, start, end, provenance):
    if start.tzinfo is None or end.tzinfo is None or end <= start:
        raise ValueError("coverage requires ordered timestamps with UTC offsets")
    width = timedelta(minutes=5)
    seen = set()
    scopes = set()

    def rows(stream):
        for window, label in read_windows(stream, labeled=True):
            key = (window.window_start, window.observed_source_ip)
            scope = (window.organization_id, window.site_id, window.source_id, window.origin)
            scopes.add(scope)
            if len(scopes) != 1 or key in seen:
                raise ValueError("expected unique windows from one source and origin")
            if (window.window_start != window_start(window.window_start, width) or
                    window.window_end - window.window_start != width or
                    window.window_end <= start or window.window_start >= end):
                raise ValueError("window outside declared coverage or invalid window alignment")
            seen.add(key)
            yield window, label

    baseline, bh = load_artifact(models / "frozen-baseline.json", FrozenBaseline)
    logistic, lh = load_artifact(models / "candidate-model.json", LogisticCandidate)
    path = models / "lightgbm-model.json"
    gh = sha256(path.read_bytes()).hexdigest()
    boosted = load_boosted(path, gh)
    hashes = dict(frozen_baseline=bh, logistic_candidate=lh, lightgbm_candidate=gh)
    with features.open("rb") as source, open(os.devnull, "w") as out:
        summary = score_windows(rows(source), baseline, logistic, hashes, out, labeled=True, boosted=boosted)
    if not seen:
        raise ValueError("no labeled feature windows")
    duration = (end - start).total_seconds()
    metrics = {}
    for name, result in summary["detectors"].items():
        metrics[name] = {k: result[k] for k in ("tp", "fp", "tn", "fn")}
        metrics[name]["false_flags_per_sensor_day"] = (
            result["fp"] * 86400 / duration if duration >= 86400 else None)
    return {"provenance": provenance, "coverage_start": start.astimezone(UTC).isoformat(),
            "coverage_end": end.astimezone(UTC).isoformat(), "monitored_seconds": duration,
            "feature_windows": len(seen), "artifact_sha256": hashes, "detectors": metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("features", type=Path)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--start", type=datetime.fromisoformat, required=True)
    parser.add_argument("--end", type=datetime.fromisoformat, required=True)
    parser.add_argument("--provenance", required=True, help="capture source and independent labeling method")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.features, args.models, args.start, args.end, args.provenance), indent=2))


if __name__ == "__main__":
    main()
