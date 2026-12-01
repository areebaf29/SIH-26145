"""Upload a completed flow JSONL file from inside the monitoring enclave."""

import argparse
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

from pydantic import ValidationError

from nexguard.delivery import Delivery, receiver_url
from nexguard.events import NetworkFlowEvent

_BATCH_SIZE = 50
_MAX_LINE_BYTES = 8 * 1024


def _read_events(path: Path) -> Iterator[str]:
    with path.open("rb") as input_file:
        line_number = 0
        while line := input_file.readline(_MAX_LINE_BYTES + 1):
            line_number += 1
            if len(line) > _MAX_LINE_BYTES:
                raise ValueError(f"flow line {line_number} exceeds the size limit")
            try:
                yield NetworkFlowEvent.model_validate_json(line).model_dump_json()
            except ValidationError:
                raise ValueError(f"invalid flow on line {line_number}") from None


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload an authorized flow JSONL file")
    parser.add_argument("flows", type=Path)
    parser.add_argument("--receiver", type=receiver_url, required=True)
    args = parser.parse_args()
    accepted = 0

    try:
        try:
            delivery = Delivery(args.receiver, os.environ.get("NEXGUARD_PASSIVE_TOKEN", ""))
        except ValueError:
            raise ValueError("set NEXGUARD_PASSIVE_TOKEN to a valid bearer token") from None

        def send(batch: list[str]) -> int:
            status = delivery.post(batch)
            if status not in (200, 204):
                reason = f"HTTP {status}" if status is not None else "receiver unavailable"
                raise ValueError(f"flow batch was not acknowledged: {reason}")
            return len(batch)

        batch = []
        for event in _read_events(args.flows):
            batch.append(event)
            if len(batch) == _BATCH_SIZE:
                accepted += send(batch)
                batch.clear()
        if batch:
            accepted += send(batch)
    except (OSError, ValueError) as error:
        print(json.dumps({"status": "error", "acknowledged_events": accepted, "message": str(error)}),
              file=sys.stderr)
        return 1

    print(json.dumps({"status": "completed", "acknowledged_events": accepted}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
