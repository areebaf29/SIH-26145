# Phase 6 rule-based findings

The rule engine reads Phase 5 feature exports and writes findings as JSON Lines. Use it inside the monitoring enclave with approved feature files.

## Evaluate your Phase 5 export

From the project root:

```sh
uv sync --locked
uv run --locked nexguard-rules features.jsonl > findings.jsonl
wc -l findings.jsonl
head -n 3 findings.jsonl
```

The terminal shows the number of evaluated windows and findings. A small benign lab capture can legitimately produce zero findings. If the command fails, check its exit status before using any output already written. The command can also read from stdin with `nexguard-rules -`.

The default policy evaluates five-minute windows. Thresholds are starting points for lab review. The detector marks matches `needs_review` so an analyst can investigate the traffic context.

| Rule | Measurement |
| --- | --- |
| `destination_fanout` | Distinct observed destination addresses from one source. |
| `destination_port_fanout` | Distinct observed destination ports from one source. |
| `high_source_volume` | Total IP-layer bytes observed from one source. |

Each finding lists the measured value, applied inclusive threshold, scope, observed source IP, and UTC time range. Its feature digest is the SHA-256 of the validated source feature object encoded as compact JSON with sorted keys. Retain the original feature export alongside its findings. The digest establishes a reproducible content reference. Signed evidence and chain-of-custody controls are later phases.

## Test matching and benign cases

The suite generates synthetic feature records and checks the rule boundaries, reproducible finding IDs, and benign results. It uses no live traffic.

```sh
uv run --locked pytest -q tests/test_rules.py
```

To evaluate different aligned window lengths or lab thresholds, pass `--policy policy.json`. Optional keys are `window_seconds`, `min_distinct_destinations`, `min_distinct_destination_ports`, and `min_source_bytes`. Omitted keys use the built-in defaults. Keep the policy with the export when comparing findings. The same feature record and effective rule settings produce the same finding ID.

The rules describe observations rather than exploit type or attacker identity. Large fan-outs and byte totals can arise from authorized services, backups, or shared addresses. Operational thresholds and false-positive rates still need validation on representative data.
