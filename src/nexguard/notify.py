"""Deliver scoped high-severity findings from the immutable ledger to an enclave webhook."""

import argparse
import json
import os
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from nexguard.database import alert_blocks, database_engine, postgres_url
from nexguard.delivery import Delivery, receiver_url
from nexguard.monitoring import KEYS, scoped


def poll(engine, db, scope, delivery):
    # Serialize workers sharing this state file. If the process dies after POST,
    # the same block hash is sent on retry for receiver-side idempotency.
    with db:
        db.execute("BEGIN IMMEDIATE")
        height = db.execute("SELECT height FROM progress").fetchone()[0]
        with engine.connect() as conn:
            rows = conn.execute(select(alert_blocks.c.height, alert_blocks.c.record,
                                       alert_blocks.c.block_hash).where(*scoped(alert_blocks, scope),
                                       alert_blocks.c.height > height).order_by(alert_blocks.c.height)
                                .limit(50)).all()
        for number, record, key in rows:
            if record["severity"] in ("high", "critical"):
                body = {"notification_id": key, "block": number, **{k: record[k] for k in
                        ("scope", "title", "subject", "severity", "detected_at")}}
                status = delivery.send_json(json.dumps(body).encode(), headers={"Idempotency-Key": key})
                if status is None or not 200 <= status < 300:
                    return False
                db.execute("INSERT INTO deliveries(id, height) VALUES (?,?)", (key, number))
            db.execute("UPDATE progress SET height=?", (number,))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    run = modes.add_parser("run")
    for k in KEYS:
        run.add_argument("--" + k.replace("_", "-"), type=UUID, required=True)
    run.add_argument("--receiver", type=receiver_url, required=True)
    run.add_argument("--once", action="store_true")
    modes.add_parser("pending")
    ack = modes.add_parser("ack")
    ack.add_argument("notification_id")
    args = parser.parse_args()
    os.umask(0o077)
    with sqlite3.connect(args.state, timeout=180) as db:
        db.execute("CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, height INTEGER, ack_at TEXT)")
        if args.mode == "pending":
            for row in db.execute("SELECT id,height FROM deliveries WHERE ack_at IS NULL ORDER BY height"):
                print(json.dumps(dict(notification_id=row[0], block=row[1])))
            return 0
        if args.mode == "ack":
            with db:
                updated = db.execute("UPDATE deliveries SET ack_at=COALESCE(ack_at,?) WHERE id=?",
                                     (datetime.now(UTC).isoformat(), args.notification_id))
            return 0 if updated.rowcount else 1
        scope = {k: getattr(args, k) for k in KEYS}
        binding = json.dumps([*[str(scope[k]) for k in KEYS], args.receiver])
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY, binding TEXT, height INTEGER)")
            db.execute("INSERT OR IGNORE INTO progress VALUES(1,?,0)", (binding,))
            if db.execute("SELECT binding FROM progress").fetchone()[0] != binding:
                parser.error("state belongs to another scope or destination")
        delivery = Delivery(args.receiver, os.environ.get("NEXGUARD_NOTIFY_TOKEN", ""))
        engine = database_engine(postgres_url(os.environ["NEXGUARD_DATABASE_URL"]))
        delay = 2
        try:
            while True:
                try:
                    ok = poll(engine, db, scope, delivery)
                except SQLAlchemyError:
                    ok = False
                if args.once:
                    return 0 if ok else 1
                if not ok:
                    print(f"Notification delivery pending; retry in {delay}s", flush=True)
                time.sleep(3 if ok else delay)
                delay = 2 if ok else min(delay * 2, 60)
        finally:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
