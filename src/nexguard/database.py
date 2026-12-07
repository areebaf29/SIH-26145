"""PostgreSQL configuration and atomic append-only telemetry storage."""

from sqlalchemy import (
    Column, DateTime, Index, MetaData, String, Table, Uuid, Integer, text, create_engine, func, select,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.exc import ArgumentError

from nexguard.events import AuthenticationFailureEvent, EndpointMetricsEvent, NetworkFlowEvent

metadata = MetaData()
telemetry = Table(
    "telemetry_events",
    metadata,
    Column("organization_id", Uuid, primary_key=True),
    Column("site_id", Uuid, primary_key=True),
    Column("source_id", Uuid, primary_key=True),
    Column("event_id", Uuid, primary_key=True),
    Column("origin", String(24), nullable=False),
    Column("observed_at", DateTime(timezone=True), nullable=False),
    Column("received_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("payload", JSONB, nullable=False),
)
Index("ix_telemetry_site_observed_at", telemetry.c.organization_id, telemetry.c.site_id, telemetry.c.observed_at)
Index(
    "ix_telemetry_source_origin_observed_at",
    telemetry.c.organization_id,
    telemetry.c.site_id,
    telemetry.c.source_id,
    telemetry.c.origin,
    telemetry.c.observed_at,
    telemetry.c.event_id,
)

Index(
    "ix_telemetry_source_received_at",
    telemetry.c.organization_id,
    telemetry.c.site_id,
    telemetry.c.source_id,
    telemetry.c.received_at,
    telemetry.c.event_id,
)


alert_blocks = Table(
    "alert_blocks", metadata,
    *(Column(k, Uuid, primary_key=True) for k in ("organization_id", "site_id", "source_id")),
    Column("height", Integer, primary_key=True),
    Column("alert_key", String(64), nullable=False),
    Column("previous_hash", String(64), nullable=False),
    Column("block_hash", String(64), nullable=False),
    Column("record", JSONB, nullable=False),
)
Index("uq_alert_key", alert_blocks.c.organization_id, alert_blocks.c.site_id,
      alert_blocks.c.source_id, alert_blocks.c.alert_key, unique=True)


def postgres_url(value: str) -> URL:
    try:
        url = make_url(value)
    except (ArgumentError, ValueError):
        raise ValueError("invalid NEXGUARD_DATABASE_URL") from None
    if url.drivername != "postgresql+psycopg" or not url.database:
        raise ValueError("NEXGUARD_DATABASE_URL must name a postgresql+psycopg database")
    return url


def database_engine(url: URL) -> Engine:
    return create_engine(
        url,
        hide_parameters=True,
        pool_pre_ping=True,
        pool_timeout=5,
        isolation_level="READ COMMITTED",
        connect_args={
            "connect_timeout": 5,
            "options": "-c statement_timeout=8000 -c lock_timeout=5000 -c timezone=UTC",
        },
    )


class BatchConflict(ValueError):
    """The source reused an event ID for a different payload."""


def store_batch(engine: Engine, events: list[EndpointMetricsEvent | AuthenticationFailureEvent] | list[NetworkFlowEvent]) -> None:
    """Store a nonempty, single-scope batch after source authorization."""
    by_id = {}
    for event in events:
        if by_id.setdefault(event.event_id, event) != event:
            raise BatchConflict

    # Sort the keys so overlapping batches claim conflicting rows in the same order.
    payloads = {}
    rows = []
    for event_id in sorted(by_id):
        event = by_id[event_id]
        payload = event.model_dump(mode="json")
        payloads[event_id] = payload
        rows.append({
            "organization_id": event.organization_id,
            "site_id": event.site_id,
            "source_id": event.source_id,
            "event_id": event_id,
            "origin": event.origin,
            "observed_at": event.observed_at,
            "payload": payload,
        })

    scope = events[0]
    with engine.begin() as conn:
        from nexguard.monitoring import detect_batch
        scope_key = "/".join(str(getattr(scope, k)) for k in ("organization_id", "site_id", "source_id"))
        conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": scope_key})
        inserted = conn.execute(insert(telemetry).values(rows).on_conflict_do_nothing(
            index_elements=list(telemetry.primary_key.columns),
        ).returning(telemetry.c.event_id)).scalars().all()
        existing = dict(conn.execute(select(telemetry.c.event_id, telemetry.c.payload).where(
            telemetry.c.organization_id == scope.organization_id,
            telemetry.c.site_id == scope.site_id,
            telemetry.c.source_id == scope.source_id,
            telemetry.c.event_id.in_(payloads),
        )).all())
        if existing != payloads:
            raise BatchConflict
        if inserted:
            detect_batch(conn, [by_id[event_id] for event_id in inserted])
