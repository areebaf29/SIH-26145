"""Continuously score settled PostgreSQL windows under a local supervisor."""

import argparse
import json
import os
import signal
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from time import perf_counter_ns
from typing import TextIO
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from nexguard.config import Settings
from nexguard.database import database_engine, postgres_url
from nexguard.feature_export import read_flow_events, utc_time
from nexguard.features import feature_windows, window_start
from nexguard.shadow import FrozenBaseline, LogisticCandidate, load_artifact, load_boosted, score_windows

WINDOW = timedelta(minutes=5)


@contextmanager
def atomic_output(path: Path) -> Iterator[TextIO]:
    staging = path.parent / ".pending"
    try:
        with staging.open("w", encoding="utf-8") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        staging.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        staging.unlink(missing_ok=True)


def follow(args: argparse.Namespace, stop: Event) -> None:
    import fcntl

    baseline, baseline_hash = load_artifact(args.baseline, FrozenBaseline)
    model_hashes = {"frozen_baseline": baseline_hash}
    candidate = None
    if args.candidate is not None:
        candidate, digest = load_artifact(args.candidate, LogisticCandidate)
        if digest != args.candidate_sha256:
            raise ValueError("candidate hash does not match the requested artifact")
        model_hashes["logistic_candidate"] = digest

    boosted = None
    if args.lightgbm:
        boosted = load_boosted(args.lightgbm, args.lightgbm_sha256)
        model_hashes["lightgbm_candidate"] = args.lightgbm_sha256
    settings = Settings()
    if settings.database_url is None:
        raise ValueError("set NEXGUARD_DATABASE_URL before following windows")
    scope = {key: getattr(args, key) for key in ("organization_id", "site_id", "source_id", "origin")}
    manifest = {
        "version": 1,
        **{key: str(value) for key, value in scope.items()},
        "start": args.start.isoformat(),
        "settle_seconds": args.settle_seconds,
        "baseline_sha256": baseline_hash,
    }
    args.output.mkdir(mode=0o700, exist_ok=True)
    with (args.output / ".lock").open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("a shadow follower already holds this output directory") from None
        state = args.output / "run.json"
        if state.exists():
            if json.loads(state.read_text(encoding="utf-8")) != manifest:
                raise ValueError("output directory belongs to a different shadow run")
        else:
            if any(args.output.glob("*.jsonl")):
                raise ValueError("existing window results have no run manifest")
            with atomic_output(state) as output:
                json.dump(manifest, output)

        cursor = args.start
        delay = timedelta(seconds=args.settle_seconds)
        with closing_engine(settings.database_url.get_secret_value()) as engine:
            while not stop.is_set() and (args.until is None or cursor < args.until):
                end = cursor + WINDOW
                result = args.output / (cursor.strftime("%Y%m%dT%H%M%SZ") + ".jsonl")
                if result.exists():
                    cursor = end
                    continue
                ready_in = ((end + delay) - datetime.now(UTC)).total_seconds()
                if ready_in > 0:
                    stop.wait(ready_in)
                    continue

                started = perf_counter_ns()
                with atomic_output(result) as output, closing(
                    read_flow_events(engine, **scope, start=cursor, end=end)
                ) as events:
                    summary = score_windows(
                        ((window, None) for window in feature_windows(events, WINDOW)),
                        baseline, candidate, model_hashes, output, boosted=boosted,
                    )
                    summary.update(
                        window_start=cursor.isoformat(), window_end=end.isoformat(),
                        read_score_write_ns=perf_counter_ns() - started,
                    )
                    print(json.dumps(summary), file=output)
                summary["durable_bucket_ns"] = perf_counter_ns() - started
                print(json.dumps(summary), flush=True)
                cursor = end


@contextmanager
def closing_engine(url: str):
    engine = database_engine(postgres_url(url))
    try:
        yield engine
    finally:
        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for scope in ("organization", "site", "source"):
        parser.add_argument(f"--{scope}-id", type=UUID, required=True)
    parser.add_argument("--origin", choices=("passive_sensor", "pcap_replay"), required=True)
    parser.add_argument("--start", type=utc_time, required=True, help="first aligned UTC window")
    parser.add_argument("--until", type=utc_time, help="optional exclusive lab stop boundary")
    parser.add_argument("--settle-seconds", type=int, default=60, help="wait after a window closes")
    parser.add_argument("--output", type=Path, required=True, help="private local output directory")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-sha256", help="expected SHA-256 of the shadow candidate")
    parser.add_argument("--lightgbm", type=Path)
    parser.add_argument("--lightgbm-sha256")
    args = parser.parse_args()
    if bool(args.lightgbm) != bool(args.lightgbm_sha256):
        parser.error("supply the LightGBM model and its expected hash together")
    if os.name != "posix":
        parser.error("the follower needs POSIX local filesystem locks")
    if args.settle_seconds < 0:
        parser.error("settle delay must be nonnegative")
    if bool(args.candidate) != bool(args.candidate_sha256):
        parser.error("supply the candidate and its expected hash together")
    if any(window_start(bound, WINDOW) != bound for bound in (args.start, args.until) if bound):
        parser.error("bounds must align with five-minute UTC windows")
    if args.until is not None and args.until <= args.start:
        parser.error("until must be later than start")

    stop = Event()

    def request_stop(_signum, _frame):
        stop.set()

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, request_stop)
    try:
        follow(args, stop)
    except ValidationError:
        print("Shadow follower failed: invalid stored event or database settings", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print("Shadow follower failed: PostgreSQL read unavailable", file=sys.stderr)
        return 1
    except (OSError, ValueError, OverflowError) as error:
        print(f"Shadow follower failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
