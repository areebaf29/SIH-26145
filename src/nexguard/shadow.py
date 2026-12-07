"""Compare local detectors on a stream of completed feature windows."""

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import nullcontext
from hashlib import sha256
from math import exp, fsum, isfinite, log1p
from pathlib import Path
from time import perf_counter_ns
from typing import Annotated, BinaryIO, Literal, TextIO

from pydantic import BaseModel, Field, FiniteFloat, ValidationError, model_validator

from nexguard.baseline import MEASUREMENTS, LabeledWindow
from nexguard.features import FeatureWindow
from nexguard.model_features import FEATURE_NAMES, model_feature_vector
from nexguard.rules import RulePolicy, evaluate_rules, feature_digest

MAX_RECORD_BYTES = 64 * 1024
MAX_ARTIFACT_BYTES = 64 * 1024
PositiveScale = Annotated[FiniteFloat, Field(ge=1)]


class FrozenBaseline(BaseModel):
    baseline: Literal["benign_median_ratio_v1"]
    window_seconds: Literal[300]
    scales: dict[str, PositiveScale]
    threshold: Annotated[FiniteFloat, Field(ge=0)]

    @model_validator(mode="after")
    def check_measurements(self) -> "FrozenBaseline":
        if set(self.scales) != set(MEASUREMENTS):
            raise ValueError("baseline scale names do not match the feature contract")
        return self

    def score(self, window: FeatureWindow) -> float:
        return max(getattr(window.features, field) / self.scales[field] for field in MEASUREMENTS)


class LogisticParameters(BaseModel):
    coefficients: tuple[FiniteFloat, ...]
    intercept: FiniteFloat


class LogisticCandidate(BaseModel):
    version: Literal[1]
    candidate: Literal["logistic"]
    feature_names: tuple[str, ...]
    transform: Literal["log1p"]
    threshold: Annotated[FiniteFloat, Field(ge=0, le=1)]
    parameters: LogisticParameters

    @model_validator(mode="after")
    def check_feature_vector(self) -> "LogisticCandidate":
        if self.feature_names != FEATURE_NAMES or len(self.parameters.coefficients) != len(FEATURE_NAMES):
            raise ValueError("candidate feature vector does not match the feature contract")
        return self

    def score(self, window: FeatureWindow) -> float:
        vector = (log1p(value) for value in model_feature_vector(window))
        logit = fsum(coefficient * value for coefficient, value in
                     zip(self.parameters.coefficients, vector, strict=True))
        logit = max(-700, min(700, logit + self.parameters.intercept))
        return 1 / (1 + exp(-logit))


def load_artifact(path: Path, schema: type[BaseModel]):
    with path.open("rb") as stream:
        raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"{schema.__name__} artifact exceeds the size limit")
    try:
        return schema.model_validate_json(raw), sha256(raw).hexdigest()
    except ValidationError:
        raise ValueError(f"invalid {schema.__name__} artifact") from None


def load_boosted(path: Path, expected_hash: str):
    with path.open("rb") as stream:
        raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    if len(raw) > MAX_ARTIFACT_BYTES or sha256(raw).hexdigest() != expected_hash:
        raise ValueError("LightGBM artifact size or digest mismatch")
    obj = json.loads(raw)
    if (obj.get("version") != 1 or obj.get("candidate") != "lightgbm" or obj.get("transform") != "log1p"
            or obj.get("feature_names") != list(FEATURE_NAMES)):
        raise ValueError("LightGBM feature contract mismatch")
    threshold = float(obj["threshold"])
    if not isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("invalid LightGBM threshold")
    try:
        from lightgbm import Booster
    except ImportError:
        raise ValueError("install lightgbm==4.6.0 to enable boosted shadow scoring") from None
    model = Booster(model_str=obj["parameters"]["booster"])
    if model.num_feature() != len(FEATURE_NAMES):
        raise ValueError("invalid LightGBM input dimensions")

    def score(window):
        vector = [log1p(v) for v in model_feature_vector(window)]
        return float(model.predict([vector], num_threads=1)[0])
    return score, threshold


def read_windows(source: BinaryIO, *, labeled: bool) -> Iterator[tuple[FeatureWindow, bool | None]]:
    line_number = 0
    while line := source.readline(MAX_RECORD_BYTES + 1):
        line_number += 1
        if len(line) > MAX_RECORD_BYTES:
            raise ValueError(f"feature line {line_number} exceeds the size limit")
        if not line.strip():
            continue
        try:
            if labeled:
                row = LabeledWindow.model_validate_json(line)
                window, actual = row.window, row.anomalous
            else:
                window, actual = FeatureWindow.model_validate_json(line), None
        except ValidationError:
            raise ValueError(f"invalid feature record on line {line_number}") from None
        yield window, actual


def score_windows(
    rows: Iterable[tuple[FeatureWindow, bool | None]],
    baseline: FrozenBaseline,
    candidate: LogisticCandidate | None,
    model_hashes: dict[str, str],
    output: TextIO,
    *,
    labeled: bool = False,
    boosted=None,
) -> dict:
    policy = RulePolicy()
    detectors = {
        "phase_6_rules": lambda window: [finding.rule_id for finding in evaluate_rules(window, policy)],
        "frozen_baseline": baseline.score,
    }
    thresholds = {"frozen_baseline": baseline.threshold}
    if candidate is not None:
        detectors["logistic_candidate"] = candidate.score
        thresholds["logistic_candidate"] = candidate.threshold
    if boosted is not None:
        detectors["lightgbm_candidate"], thresholds["lightgbm_candidate"] = boosted
    counts = {name: Counter() for name in detectors}
    total_ns = Counter()
    max_ns = Counter()
    windows = 0

    for window, actual in rows:
        scores = {}
        for name, score_window in detectors.items():
            started = perf_counter_ns()
            try:
                score = score_window(window)
            except (ValueError, OverflowError):
                raise ValueError(f"invalid feature values for window {windows + 1}") from None
            elapsed = perf_counter_ns() - started
            flagged = bool(score) if name == "phase_6_rules" else score > thresholds[name]
            scores[name] = {
                "rule_ids" if name == "phase_6_rules" else "score": score,
                "would_flag": flagged,
                "elapsed_ns": elapsed,
            }
            if name in thresholds:
                scores[name]["threshold"] = thresholds[name]
            total_ns[name] += elapsed
            max_ns[name] = max(max_ns[name], elapsed)
            counts[name]["would_flag"] += flagged
            if actual is not None:
                outcome = ("tp" if actual else "fp") if flagged else ("fn" if actual else "tn")
                counts[name][outcome] += 1

        record = {
            "version": 1,
            "mode": "shadow",
            "organization_id": str(window.organization_id),
            "site_id": str(window.site_id),
            "source_id": str(window.source_id),
            "origin": window.origin,
            "window_start": window.window_start.isoformat(),
            "window_end": window.window_end.isoformat(),
            "feature_sha256": feature_digest(window),
            "artifact_sha256": model_hashes,
            "detectors": scores,
        }
        if actual is not None:
            record["anomalous"] = actual
        print(json.dumps(record, allow_nan=False), file=output, flush=True)
        windows += 1

    return {
        "status": "completed",
        "mode": "shadow",
        "windows": windows,
        "artifact_sha256": model_hashes,
        "detectors": {
            name: {
                "would_flag": counts[name]["would_flag"],
                "mean_ns": round(total_ns[name] / windows) if windows else None,
                "max_ns": max_ns[name] if windows else None,
                **({key: counts[name][key] for key in ("tp", "fp", "tn", "fn")} if labeled else {}),
            }
            for name in detectors
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("features", help="feature JSONL path or - for stdin")
    parser.add_argument("--baseline", type=Path, required=True, help="frozen baseline JSON")
    parser.add_argument("--candidate", type=Path, help="optional logistic candidate JSON")
    parser.add_argument("--labeled", action="store_true", help="read Phase 7 labeled windows")
    args = parser.parse_args()
    try:
        baseline, digest = load_artifact(args.baseline, FrozenBaseline)
        hashes = {"frozen_baseline": digest}
        candidate = None
        if args.candidate is not None:
            candidate, hashes["logistic_candidate"] = load_artifact(args.candidate, LogisticCandidate)
        source = nullcontext(sys.stdin.buffer) if args.features == "-" else Path(args.features).open("rb")
        with source as stream:
            summary = score_windows(read_windows(stream, labeled=args.labeled),
                                    baseline, candidate, hashes, sys.stdout, labeled=args.labeled)
    except (OSError, ValueError) as error:
        print(json.dumps({"status": "error", "message": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(summary), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
