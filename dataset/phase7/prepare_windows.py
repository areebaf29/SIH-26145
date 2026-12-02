"""Join offline NexGuard flow summaries to publisher labels and emit labeled windows."""

import argparse
import json
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import UTC, timedelta
from pathlib import Path

from nexguard.events import NetworkFlowEvent
from nexguard.features import feature_windows, window_start
from nexguard.sensor.frames import read_pcap

WIDTH = timedelta(minutes=5)


def zeek_labels(path):
    """Yield directional labels only where Zeek observed packets in that direction."""
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("#") or not line.strip():
                continue
            fields = line.split()
            if len(fields) != 23:
                raise ValueError("unexpected IoT-23 Zeek label schema")
            timestamp, _, source, sport, destination, dport, protocol, _, duration = fields[:9]
            if protocol not in {"tcp", "udp"}:
                continue
            start = float(timestamp)
            end = start + (0 if duration == "-" else float(duration))
            label = fields[21].lower()
            if label not in {"benign", "malicious"}:
                label = "unknown"
            protocol_id = {"tcp": 6, "udp": 17}[protocol]
            if fields[16] not in {"0", "-"}:
                yield (protocol_id, source, int(sport), destination, int(dport)), start, end, label
            if fields[18] not in {"0", "-"}:
                yield (protocol_id, destination, int(dport), source, int(sport)), start, end, label


def cic_labels(path):
    """CICIDS2017 timestamps are minute-resolution in the pinned parquet mirror."""
    import duckdb

    with duckdb.connect() as connection:
        rows = connection.execute("""
            SELECT "Source IP", "Source Port", "Destination IP", "Destination Port",
                   "Protocol", "Timestamp", "Flow Duration", "Label"
            FROM read_parquet(?)
            WHERE "Timestamp" IS NOT NULL AND "Flow Duration" >= 0 AND "Label" IS NOT NULL
            """, [str(path)]).fetchall()
    for source, sport, destination, dport, protocol, timestamp, duration, label in rows:
        if None in (source, sport, destination, dport, protocol):
            continue
        start = timestamp.replace(tzinfo=UTC).timestamp()
        end = start + 60 + duration / 1_000_000
        verdict = "benign" if label == "BENIGN" else "malicious"
        yield (protocol, source, sport, destination, dport), start, end, verdict
        if (source, sport) != (destination, dport):
            yield (protocol, destination, dport, source, sport), start, end, verdict


def label_index(rows):
    index = defaultdict(list)
    for key, start, end, label in rows:
        index[key].append((start, end, label))
    return {key: (sorted(start for start, _, _ in spans), sorted(spans))
            for key, spans in index.items()}


def classify(event, index, *, slop):
    data = event.data
    key = (data.ip_protocol, str(data.source_ip), data.source_port,
           str(data.destination_ip), data.destination_port)
    if key not in index:
        return "unmatched"
    when = event.observed_at.timestamp()
    starts, spans = index[key]
    matches = {label for _, end, label in spans[:bisect_right(starts, when + slop)]
               if (when < end if slop == 0 else when - slop <= end)}
    if not matches:
        return "unmatched"
    if len(matches) != 1 or "unknown" in matches:
        return "ambiguous"
    return matches.pop()


def prepare(capture, flows, labels, output, *, slop):
    with capture.open("rb") as stream:
        packets = read_pcap(stream)
        first = last = next(packets).observed_at
        for packet in packets:
            first = min(first, packet.observed_at)
            last = max(last, packet.observed_at)
    index = label_index(labels)
    totals = Counter()
    observations = defaultdict(Counter)
    events = []
    with flows.open(encoding="utf-8") as stream:
        for line in stream:
            event = NetworkFlowEvent.model_validate_json(line)
            bucket = window_start(event.observed_at, WIDTH)
            if bucket < first or bucket + WIDTH > last:
                continue
            key = (event.organization_id, event.site_id, event.source_id, event.origin,
                   bucket, str(event.data.source_ip))
            verdict = classify(event, index, slop=slop)
            observations[key][verdict] += 1
            totals[verdict] += 1
            events.append(event)
    events.sort(key=lambda event: event.observed_at)
    windows = Counter()
    with output.open("w", encoding="utf-8") as stream:
        for row in feature_windows(events, WIDTH):
            key = (row.organization_id, row.site_id, row.source_id, row.origin,
                   row.window_start, row.observed_source_ip)
            votes = observations[key]
            if votes["malicious"]:
                label = "malicious"
            elif votes["benign"] == votes.total():
                label = "benign"
            else:
                windows["excluded"] += 1
                continue
            windows[label] += 1
            print(json.dumps({"anomalous": label == "malicious",
                              "window": row.model_dump(mode="json")}), file=stream)
    return {
        "capture_bounds_utc": [first.isoformat(), last.isoformat()],
        "flow_matches": dict(totals),
        "windows": dict(windows),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("iot23", "cicids2017"), required=True)
    for name in ("capture", "flows", "labels", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    zeek = args.format == "iot23"
    labels = zeek_labels(args.labels) if zeek else cic_labels(args.labels)
    report = prepare(args.capture, args.flows, labels, args.output, slop=1e-5 if zeek else 0)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
