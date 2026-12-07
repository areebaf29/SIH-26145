"""Atomic, source-scoped health snapshots from receive-side live capture."""

import os
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from nexguard.events import UtcTimestamp


class Heartbeat(BaseModel):
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    observed_at: UtcTimestamp
    interval_seconds: int = Field(ge=1, le=3600)
    status: Literal["started", "running", "stopped"]


def heartbeat_path(directory, scope):
    return directory / ("_".join(str(scope[k]) for k in ("organization_id", "site_id", "source_id")) + ".json")


def publish(directory: Path, scope: dict, interval: int, status: str):
    record = Heartbeat(**scope, observed_at=datetime.now(UTC), interval_seconds=interval, status=status)
    stream = NamedTemporaryFile(dir=directory, delete=False)
    path = Path(stream.name)
    try:
        with stream:
            stream.write(record.model_dump_json().encode("utf-8"))
            os.fchmod(stream.fileno(), 0o640)
        os.replace(path, heartbeat_path(directory, scope))
    finally:
        path.unlink(missing_ok=True)


def snapshot(directory: Path | None, scope: dict, now: datetime):
    if directory is None:
        return {"status": "unconfigured"}
    try:
        with heartbeat_path(directory, scope).open("rb") as stream:
            data = stream.read(4097)
        record = Heartbeat.model_validate_json(data)
        if len(data) > 4096 or any(getattr(record, k) != v for k, v in scope.items()):
            raise ValueError("invalid source snapshot")
        age = (now - record.observed_at).total_seconds()
        if age < -1:
            raise ValueError("sensor clock ahead")
    except FileNotFoundError:
        return {"status": "waiting"}
    except (OSError, ValueError):
        return {"status": "unavailable"}
    status = record.status
    if status != "stopped":
        status = "overdue" if age >= 3 * record.interval_seconds else "healthy"
    return {"status": status, "last_heartbeat": record.observed_at}
