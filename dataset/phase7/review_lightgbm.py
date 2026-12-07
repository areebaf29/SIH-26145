"""Review false flags and calibrate a shadow-only threshold on separate labeled captures."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
from statistics import median

from nexguard.model_features import FEATURE_NAMES, model_feature_vector
from nexguard.shadow import load_boosted, read_windows


def examples(paths):
    for path in paths:
        with path.open("rb") as stream:
            yield from read_windows(stream, labeled=True)


def protocol(window):
    counts = window.features.protocol_flow_counts
    if len(counts) != 1:
        return "mixed"
    return {6: "TCP", 17: "UDP"}.get(next(iter(counts)), "other")


def evaluate(rows, score, original, candidate):
    counts = {
        name: Counter(dict.fromkeys(("tp", "fp", "tn", "fn"), 0))
        for name in ("original", "candidate")
    }
    flagged = defaultdict(list)
    patterns = Counter()
    for window, actual in rows:
        prediction = score(window)
        for name, threshold in (("original", original), ("candidate", candidate)):
            positive = prediction > threshold
            outcome = (
                ("tp" if actual else "fp") if positive else ("fn" if actual else "tn")
            )
            counts[name][outcome] += 1
        if not actual and prediction > original:
            patterns[protocol(window)] += 1
            for name, value in zip(
                FEATURE_NAMES, model_feature_vector(window), strict=True
            ):
                flagged[name].append(value)
    return {
        "counts": counts,
        "original_false_flags_by_protocol": patterns,
        "original_false_flag_medians": {k: median(v) for k, v in flagged.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("train", "validation"):
        parser.add_argument("--" + name, nargs="+", required=True, type=Path)
    for name in ("review", "holdout", "model"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()

    def digest(path):
        with path.open("rb") as stream:
            from hashlib import file_digest

            return file_digest(stream, "sha256").hexdigest()

    groups = [args.train, args.validation, [args.review], [args.holdout]]
    fingerprints = [[digest(path) for path in group] for group in groups]
    ids = sum(fingerprints, [])
    if len(ids) != len(set(ids)):
        parser.error("the input splits overlap")
    model_id = sha256(args.model.read_bytes()).hexdigest()
    score, threshold = load_boosted(args.model, model_id)
    benign = sorted(
        score(window) for window, actual in examples(args.validation) if not actual
    )
    candidate = benign[ceil(0.995 * len(benign)) - 1]
    train = defaultdict(list)
    for window, actual in examples(args.train):
        if not actual:
            for name, value in zip(
                FEATURE_NAMES, model_feature_vector(window), strict=True
            ):
                train[name].append(value)
    report = {
        "model_sha256": model_id,
        "feature_file_sha256": dict(
            zip(("train", "validation", "review", "holdout"), fingerprints)
        ),
        "original_threshold": threshold,
        "candidate_threshold": candidate,
        "validation_benign_percentile": 99.5,
        "training_benign_medians": {k: median(v) for k, v in train.items()},
        "validation": evaluate(examples(args.validation), score, threshold, candidate),
        "friday_review": evaluate(examples([args.review]), score, threshold, candidate),
        "untouched_capture": evaluate(
            examples([args.holdout]), score, threshold, candidate
        ),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
