"""Bounded on-disk queue with stable event IDs and a fixed source scope."""

import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterator
from uuid import UUID

from nexguard.events import EndpointMetricsEvent

Scope = tuple[UUID, UUID, UUID]


class SpoolBindingError(ValueError):
    """The queue belongs to a different source or receiver."""


class Spool:
    def __init__(self, db: sqlite3.Connection, limit: int):
        self._db = db
        self._limit = limit

    @classmethod
    @contextmanager
    def open(
        cls, path: Path, *, scope: Scope, limit: int, receiver: str | None,
    ) -> Iterator["Spool"]:
        db = sqlite3.connect(path, timeout=5)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS queue (
                        sequence INTEGER PRIMARY KEY,
                        event_id TEXT NOT NULL UNIQUE,
                        payload TEXT NOT NULL
                    )
                """)
                bindings = {"scope": ":".join(map(str, scope))}
                if receiver is not None:
                    bindings["receiver"] = receiver
                for key, value in bindings.items():
                    db.execute("INSERT OR IGNORE INTO settings VALUES (?, ?)", (key, value))
                    stored, = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
                    if stored != value:
                        raise SpoolBindingError(f"spool belongs to a different {key}; use a separate file")
            yield cls(db, limit)
        finally:
            db.close()

    def count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    def add(self, event: EndpointMetricsEvent) -> bool:
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if self.count() >= self._limit:
                return False
            self._db.execute(
                "INSERT INTO queue (event_id, payload) VALUES (?, ?)",
                (str(event.event_id), event.model_dump_json()),
            )
        return True

    def batch(self, limit: int) -> list[tuple[str, str]]:
        return self._db.execute(
            "SELECT event_id, payload FROM queue ORDER BY sequence LIMIT ?", (limit,),
        ).fetchall()

    def acknowledge(self, batch: list[tuple[str, str]]) -> None:
        with self._db:
            self._db.executemany(
                "DELETE FROM queue WHERE event_id = ?", ((event_id,) for event_id, _ in batch),
            )

    def oldest_age_seconds(self) -> int | None:
        row = self._db.execute("SELECT payload FROM queue ORDER BY sequence LIMIT 1").fetchone()
        if row is None:
            return None
        event = EndpointMetricsEvent.model_validate_json(row[0])
        return max(0, int((datetime.now(UTC) - event.observed_at).total_seconds()))
