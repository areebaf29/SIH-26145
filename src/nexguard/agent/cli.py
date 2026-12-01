"""Resident, unprivileged collection of approved aggregate host metrics."""

import argparse
import json
import os
import signal
import sqlite3
import sys
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic, sleep, time
from uuid import UUID, uuid4

import psutil

from nexguard.agent.spool import Scope, Spool
from nexguard.delivery import Delivery, receiver_url
from nexguard.events import EndpointMetrics, EndpointMetricsEvent


def _integer(maximum: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as error:
            raise argparse.ArgumentTypeError("expected an integer") from error
        if not 1 <= number <= maximum:
            raise argparse.ArgumentTypeError(f"expected a value from 1 to {maximum}")
        return number

    return parse


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collect authorized aggregate endpoint metrics")
    for name in ("organization", "site", "source"):
        parser.add_argument(f"--{name}-id", type=UUID, required=True)
    parser.add_argument("--spool", type=Path, required=True, help="SQLite queue in a private directory")
    parser.add_argument("--receiver", type=receiver_url, help="HTTPS endpoint, or HTTP on literal loopback for tests")
    parser.add_argument("--interval", type=_integer(3600), default=5, help="sample interval in seconds")
    parser.add_argument("--health-interval", type=_integer(3600), default=30)
    parser.add_argument("--max-events", type=_integer(100_000), default=10_000)
    parser.add_argument("--batch-size", type=_integer(200), default=50)
    parser.add_argument("--samples", type=_integer(86_400), help="stop after this many sample attempts")
    return parser


def _report(status: str, **details: object) -> None:
    print(json.dumps({
        "kind": "endpoint_agent_health",
        "status": status,
        "observed_at": datetime.now(UTC).isoformat(),
        **details,
    }), file=sys.stderr, flush=True)


def _collect(scope: Scope) -> EndpointMetricsEvent:
    organization, site, source = scope
    return EndpointMetricsEvent(
        schema_version="1",
        event_type="endpoint_metrics",
        origin="endpoint_agent",
        event_id=uuid4(),
        organization_id=organization,
        site_id=site,
        source_id=source,
        observed_at=datetime.now(UTC),
        data=EndpointMetrics(
            cpu_percent=psutil.cpu_percent(),
            memory_percent=psutil.virtual_memory().percent,
            uptime_seconds=max(0, int(time() - psutil.boot_time())),
        ),
    )


@contextmanager
def _shutdown_signal():

    def request_stop(_signum, _frame):
        # A Python signal handler can interrupt Event.wait while it owns its
        # non-reentrant lock. Set a flag instead of calling Event.set here.
        nonlocal stopping
        stopping = True

    stopping = False
    previous = {
        number: signal.signal(number, request_stop)
        for number in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        yield lambda: stopping
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def _run(args: argparse.Namespace, scope: Scope, spool: Spool, delivery: Delivery | None) -> None:
    psutil.cpu_percent()  # Prime the nonblocking CPU measurement.
    now = monotonic()
    sample_at = now + args.interval
    health_at = now + args.health_interval
    deliver_at = now if delivery is not None else float("inf")
    retry_delay = 2
    samples = sent = skipped = failures = 0

    def health(status: str) -> None:
        _report(
            status, queued=spool.count(), queue_limit=args.max_events,
            oldest_queued_age_seconds=spool.oldest_age_seconds(),
            samples=samples, acknowledged=sent, skipped_full=skipped, delivery_failures=failures,
        )

    with _shutdown_signal() as stopping:
        health("started")
        while not stopping():
            now = monotonic()
            if now >= sample_at:
                samples += 1
                if not spool.add(_collect(scope)):
                    skipped += 1
                sample_at = now + args.interval
            if delivery is not None and not stopping() and now >= deliver_at:
                batch = spool.batch(args.batch_size)
                if not batch:
                    deliver_at = sample_at
                else:
                    status = delivery.post(payload for _, payload in batch)
                    if status in (200, 204):
                        spool.acknowledge(batch)
                        sent += len(batch)
                        retry_delay = 2
                        deliver_at = monotonic()
                    else:
                        failures += 1
                        _report("delivery_failed", http_status=status, retry_seconds=retry_delay)
                        deliver_at = monotonic() + retry_delay
                        retry_delay = min(retry_delay * 2, 60)
            if now >= health_at:
                health("running")
                health_at = now + args.health_interval
            if args.samples is not None and samples >= args.samples:
                break
            # Poll the stop flag without holding a lock across signal delivery.
            delay = min(sample_at, health_at, deliver_at) - monotonic()
            if delay > 0:
                sleep(min(delay, 0.25))
        health("stopped")


def main() -> int:
    args = _parser().parse_args()
    try:
        delivery = None
        if args.receiver:
            try:
                delivery = Delivery(args.receiver, os.environ.get("NEXGUARD_AGENT_TOKEN", ""))
            except ValueError:
                raise ValueError("set NEXGUARD_AGENT_TOKEN to a valid bearer token") from None
        scope = (args.organization_id, args.site_id, args.source_id)
        with Spool.open(args.spool, scope=scope, limit=args.max_events, receiver=args.receiver) as spool:
            _run(args, scope, spool, delivery)
    except (OSError, sqlite3.Error, psutil.Error, ValueError) as error:
        _report("error", message=str(error))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
