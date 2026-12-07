"""Command-line interface for replay and passive capture."""

import argparse
import json
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path
from hashlib import file_digest
from time import monotonic
from typing import TextIO
from uuid import UUID, uuid4, uuid5

from nexguard.sensor.flows import FlowBuffer
from nexguard.sensor.frames import CaptureFormatError, read_pcap
from nexguard.sensor.heartbeat import publish
from nexguard.sensor.live import LinuxCapture


def positive_int(maximum: int):
    def parse(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError as error:
            raise argparse.ArgumentTypeError("expected an integer") from error
        if not 1 <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected a value from 1 to {maximum}")
        return value

    return parse


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect authorized IP flow metadata")
    shared = argparse.ArgumentParser(add_help=False)
    for scope in ("organization", "site", "source"):
        shared.add_argument(f"--{scope}-id", type=UUID, required=True)
    shared.add_argument("--window-seconds", type=positive_int(3600), default=5)
    shared.add_argument("--max-flows", type=positive_int(100_000), default=4096)
    modes = parser.add_subparsers(dest="mode", required=True)
    replay = modes.add_parser("replay", parents=[shared], help="Read classic Ethernet PCAP")
    replay.add_argument("capture")
    live = modes.add_parser("live", parents=[shared], help="Receive from a Linux interface")
    live.add_argument("--interface", required=True)
    live.add_argument("--health-seconds", type=positive_int(3600), default=10)
    live.add_argument("--heartbeat-directory", type=Path, help="Publish health snapshots in this existing enclave directory")
    live.add_argument("--duration-seconds", type=positive_int(86_400))
    return parser


def _buffer(args: argparse.Namespace, origin, event_id, output: TextIO) -> FlowBuffer:
    def emit(event):
        print(event.model_dump_json(), file=output, flush=True)

    return FlowBuffer(
        scope=(args.organization_id, args.site_id, args.source_id),
        origin=origin,
        event_id=event_id,
        emit=emit,
        window_seconds=args.window_seconds,
        max_flows=args.max_flows,
    )


def _report(buffer: FlowBuffer, origin: str, status: str, **metrics: object) -> None:
    print(json.dumps({
        "kind": "sensor_health",
        "observed_at": datetime.now(UTC).isoformat(),
        "origin": origin,
        "status": status,
        "frames_received": buffer.frames_received,
        "frames_skipped": buffer.frames_skipped,
        "events_emitted": buffer.events_emitted,
        "capacity_flushes": buffer.capacity_flushes,
        **metrics,
    }), file=sys.stderr, flush=True)


def _replay(args: argparse.Namespace, output: TextIO) -> None:
    origin = "pcap_replay"
    with open(args.capture, "rb") as source:
        digest = file_digest(source, "sha256").hexdigest()
        source.seek(0)
        namespace = uuid5(args.source_id, (
            f"nexguard:pcap:v1:{args.organization_id}:{args.site_id}:"
            f"{digest}:{args.window_seconds}:{args.max_flows}"
        ))
        buffer = _buffer(args, origin, lambda index: uuid5(namespace, str(index)), output)
        for frame in read_pcap(source):
            buffer.add(frame)
        buffer.flush()
    _report(buffer, origin, "completed")


def _live(args: argparse.Namespace, output: TextIO) -> None:
    origin = "passive_sensor"
    buffer = _buffer(args, origin, lambda _: uuid4(), output)
    stopping = False

    def request_stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    previous = {
        signum: signal.signal(signum, request_stop) for signum in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        with LinuxCapture.open(args.interface) as capture:
            start = monotonic()
            next_report = start + args.health_seconds
            kernel_packets = kernel_drops = 0

            def report(status: str) -> None:
                nonlocal kernel_packets, kernel_drops
                packets, drops = capture.read_counters()
                kernel_packets += packets
                kernel_drops += drops
                if args.heartbeat_directory:
                    scope = {k: getattr(args, k) for k in ("organization_id", "site_id", "source_id")}
                    try:
                        publish(args.heartbeat_directory, scope, args.health_seconds, status)
                    except OSError as error:
                        print(json.dumps({"kind": "heartbeat_write_error", "message": str(error)}),
                              file=sys.stderr, flush=True)
                _report(
                    buffer, origin, status, interface=args.interface,
                    socket_packets=kernel_packets, socket_drops=kernel_drops,
                )

            report("started")
            while not stopping:
                now = monotonic()
                if args.duration_seconds is not None and now - start >= args.duration_seconds:
                    break
                if now >= next_report:
                    report("running")
                    next_report = now + args.health_seconds
                frame = capture.receive()
                if frame is None:
                    buffer.advance(datetime.now(UTC))
                else:
                    buffer.add(frame)
            buffer.flush()
            report("stopped")
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def main() -> int:
    args = _parser().parse_args()
    try:
        if args.mode == "replay":
            _replay(args, sys.stdout)
        else:
            _live(args, sys.stdout)
    except (OSError, CaptureFormatError) as error:
        print(json.dumps({"kind": "sensor_error", "message": str(error)}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
