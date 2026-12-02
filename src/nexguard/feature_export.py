"""Export feature windows from one authorized PostgreSQL sensor scope."""

import argparse
import json
import sys
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime, timedelta
from uuid import UUID

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from nexguard.config import Settings
from nexguard.database import database_engine, postgres_url, telemetry
from nexguard.events import NetworkFlowEvent, UtcTimestamp
from nexguard.features import feature_windows, window_start

_timestamp = TypeAdapter(UtcTimestamp)


def utc_time(value: str) -> datetime:
    try:
        return _timestamp.validate_python(value)
    except (ValidationError, OverflowError):
        raise argparse.ArgumentTypeError("use an RFC 3339 timestamp with a timezone") from None


def read_flow_events(
    engine: Engine, *, organization_id: UUID, site_id: UUID, source_id: UUID,
    origin: str, start: datetime, end: datetime,
) -> Iterator[NetworkFlowEvent]:
    statement = select(telemetry.c.payload).where(
        telemetry.c.organization_id == organization_id,
        telemetry.c.site_id == site_id,
        telemetry.c.source_id == source_id,
        telemetry.c.origin == origin,
        telemetry.c.observed_at >= start,
        telemetry.c.observed_at < end,
    ).order_by(telemetry.c.observed_at, telemetry.c.event_id).execution_options(yield_per=1000)

    with engine.begin() as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        with connection.execute(statement) as result:
            for payload in result.scalars():
                yield NetworkFlowEvent.model_validate(payload)


def main() -> int:
    parser = argparse.ArgumentParser(description="Export deterministic network features from PostgreSQL")
    for scope in ("organization", "site", "source"):
        parser.add_argument(f"--{scope}-id", type=UUID, required=True)
    parser.add_argument("--origin", choices=("passive_sensor", "pcap_replay"), required=True)
    parser.add_argument("--start", type=utc_time, required=True, help="inclusive window boundary")
    parser.add_argument("--end", type=utc_time, required=True, help="exclusive window boundary")
    parser.add_argument("--window-seconds", type=int, default=300)
    args = parser.parse_args()

    if not 1 <= args.window_seconds <= 3600:
        parser.error("window length must be between 1 and 3600 seconds")
    width = timedelta(seconds=args.window_seconds)
    if not timedelta(0) < args.end - args.start <= timedelta(days=31):
        parser.error("export range must be greater than zero and at most 31 days")
    try:
        aligned = all(window_start(bound, width) == bound for bound in (args.start, args.end))
    except OverflowError:
        aligned = False
    if not aligned:
        parser.error("start and end must align with the selected UTC window length")

    emitted = 0
    engine = None
    try:
        settings = Settings()
        if settings.database_url is None:
            raise ValueError("set NEXGUARD_DATABASE_URL before exporting features")
        engine = database_engine(postgres_url(settings.database_url.get_secret_value()))
        with closing(read_flow_events(
            engine, organization_id=args.organization_id, site_id=args.site_id,
            source_id=args.source_id, origin=args.origin, start=args.start, end=args.end,
        )) as records:
            for window in feature_windows(records, width):
                print(window.model_dump_json(), flush=True)
                emitted += 1
    except ValidationError:
        print("Feature export failed: invalid stored event or database settings", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print("Feature export failed: PostgreSQL read unavailable", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"Feature export failed: {error}", file=sys.stderr)
        return 1
    finally:
        if engine is not None:
            engine.dispose()

    print(json.dumps({"status": "completed", "feature_windows": emitted}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
