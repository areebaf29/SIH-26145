"""Read feature JSONL and write reviewable rule findings as JSONL."""

import argparse
import json
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import BinaryIO

from pydantic import ValidationError

from nexguard.features import FeatureWindow
from nexguard.rules import RulePolicy, evaluate_rules

_MAX_RECORD_SIZE = 64 * 1024
_MAX_POLICY_SIZE = 8 * 1024


def _read_policy(path: Path | None) -> RulePolicy:
    if path is None:
        return RulePolicy()
    with path.open("rb") as file:
        data = file.read(_MAX_POLICY_SIZE + 1)
    if len(data) > _MAX_POLICY_SIZE:
        raise ValueError("rule policy file exceeds the size limit")
    try:
        return RulePolicy.model_validate_json(data)
    except ValidationError:
        raise ValueError("invalid rule policy JSON") from None


def _run(source: BinaryIO, policy: RulePolicy) -> tuple[int, int]:
    line_number = windows = findings = 0
    while line := source.readline(_MAX_RECORD_SIZE + 1):
        line_number += 1
        if len(line) > _MAX_RECORD_SIZE:
            raise ValueError(f"feature line {line_number} exceeds the size limit")
        if not line.strip():
            continue
        try:
            window = FeatureWindow.model_validate_json(line)
        except ValidationError:
            raise ValueError(f"invalid feature record on line {line_number}") from None

        try:
            for finding in evaluate_rules(window, policy):
                print(finding.model_dump_json(), flush=True)
                findings += 1
        except ValueError as error:
            raise ValueError(f"feature line {line_number}: {error}") from None
        windows += 1
    return windows, findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate explainable rules on exported network features")
    parser.add_argument("features", help="Phase 5 feature JSONL path or - for stdin")
    parser.add_argument("--policy", type=Path, help="optional lab policy JSON")
    args = parser.parse_args()

    try:
        policy = _read_policy(args.policy)
        source = nullcontext(sys.stdin.buffer) if args.features == "-" else Path(args.features).open("rb")
        with source as input_file:
            windows, findings = _run(input_file, policy)
    except (OSError, ValueError) as error:
        print(json.dumps({"status": "error", "message": str(error)}), file=sys.stderr)
        return 1

    print(json.dumps({"status": "completed", "feature_windows": windows, "findings": findings}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
