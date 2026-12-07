"""Enclave-side five-minute detection and append-only forensic records."""

import json
import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import batched
from uuid import UUID

from sqlalchemy import DateTime, func, select
from nexguard.database import alert_blocks, telemetry
from nexguard.rules import RulePolicy

KEYS = ("organization_id", "site_id", "source_id")
GENESIS = "0" * 64
WINDOW = timedelta(minutes=5)
POLICY = RulePolicy()


def digest(value):
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def scoped(table, scope):
    return [table.c[k] == scope[k] for k in KEYS]


def detect_batch(conn, events):
    """Called inside the serialized scope write transaction. Retries pass only new rows."""
    scope = {k: getattr(events[0], k) for k in KEYS}
    data = telemetry.c.payload["data"]
    groups = set()
    for event in events:
        if event.event_type == "endpoint_metrics":
            continue
        start = event.observed_at.replace(
            minute=event.observed_at.minute // 5 * 5, second=0, microsecond=0
        )
        groups.add((False, start, event.origin, event.event_type))
        half = WINDOW / 2
        offset_start = start + half if event.observed_at >= start + half else start - half
        groups.add((True, offset_start, event.origin, event.event_type))
    for offset, start, origin, kind in sorted(groups):
        base = [
            *scoped(telemetry, scope),
            telemetry.c.origin == origin,
            telemetry.c.observed_at >= start,
            telemetry.c.observed_at < start + WINDOW,
            telemetry.c.payload["event_type"].astext == kind,
        ]
        src = data["source_ip"].astext
        dst = data["destination_ip"].astext
        checks = (
            [
                (
                    "Possible brute force",
                    "high",
                    src,
                    func.count(),
                    10,
                    "failed authentications",
                    None,
                )
            ]
            if kind == "authentication_failure"
            else [
                (
                    "Possible port scan",
                    "high",
                    src,
                    func.count(data["destination_port"].astext.distinct()),
                    POLICY.min_distinct_destination_ports,
                    "distinct destination ports",
                    None,
                ),
                (
                    "Destination fan-out",
                    "medium",
                    src,
                    func.count(dst.distinct()),
                    POLICY.min_distinct_destinations,
                    "distinct destinations",
                    None,
                ),
                (
                    "Possible DoS",
                    "high",
                    dst,
                    func.sum(data["byte_count"].as_numeric(30, 0)),
                    POLICY.min_source_bytes,
                    "received IP bytes",
                    func.count(src.distinct()),
                ),
            ]
        )
        # Optional receive-side policy, bound to one source and destination by the operator.
        policy = os.getenv("NEXGUARD_RESTRICTED_TCP_SCOPE")
        policy_match = kind == "network_flow" and policy == "/".join(
            str(scope[k]) for k in KEYS
        )
        restricted = os.getenv("NEXGUARD_RESTRICTED_TCP_DESTINATION")
        if policy_match and restricted:
            checks.append(
                (
                    "Restricted service access",
                    "medium",
                    src,
                    func.count(),
                    1,
                    "restricted flow records",
                    None,
                )
            )
        for title, severity, host, measure, threshold, unit, source_count in checks:
            if offset and title == "Restricted service access":
                continue
            conditions = list(base)
            if title == "Restricted service access":
                conditions.extend(
                    (
                        dst == restricted,
                        data["ip_protocol"].as_integer() == 6,
                        data["destination_port"].as_integer()
                        == int(os.getenv("NEXGUARD_RESTRICTED_TCP_PORT", "80")),
                    )
                )
            columns = [host, measure, func.count()]
            if source_count is not None:
                columns.append(source_count)
            query = (
                select(*columns)
                .where(*conditions)
                .group_by(host)
                .having(measure >= threshold)
                .order_by(host)
            )
            if offset:
                # An offset finding covers a crossing that neither half detects alone.
                midpoint = start + WINDOW / 2
                for side in (telemetry.c.observed_at < midpoint, telemetry.c.observed_at >= midpoint):
                    query = query.having(func.coalesce(measure.filter(side), 0) < threshold)
            for row in conn.execute(query):
                subject, value = row[:2]
                label = (
                    "Possible distributed DoS"
                    if len(row) == 4 and row[3] >= 2
                    else title
                )
                key = digest([start.isoformat(), origin, label, subject])
                condition = scoped(alert_blocks, scope)
                if conn.scalar(
                    select(alert_blocks.c.height).where(
                        *condition, alert_blocks.c.alert_key == key
                    )
                ):
                    continue
                # Neighboring overlapping windows can describe the same incident.
                record_data = alert_blocks.c.record
                if conn.scalar(select(alert_blocks.c.height).where(
                    *condition, record_data["origin"].astext == origin,
                    record_data["title"].astext == label, record_data["subject"].astext == subject,
                    record_data["window_start"].astext.cast(DateTime(timezone=True)) < start + WINDOW,
                    record_data["window_end"].astext.cast(DateTime(timezone=True)) > start,
                ).limit(1)):
                    continue
                evidence = conn.execute(
                    select(
                        telemetry.c.event_id,
                        telemetry.c.observed_at,
                        telemetry.c.payload,
                    )
                    .where(*conditions, host == subject)
                    .order_by(telemetry.c.observed_at, telemetry.c.event_id)
                    .limit(512)
                )
                refs = []
                for eid, stamp, payload in evidence:
                    refs.append(
                        {
                            "event_id": str(eid),
                            "observed_at": stamp.isoformat(),
                            "sha256": digest(payload),
                        }
                    )
                previous = conn.execute(
                    select(alert_blocks.c.height, alert_blocks.c.block_hash)
                    .where(*condition)
                    .order_by(alert_blocks.c.height.desc())
                    .limit(1)
                ).first()
                height, parent = (
                    (previous[0] + 1, previous[1]) if previous else (1, GENESIS)
                )
                record = {
                    "scope": {k: str(v) for k, v in scope.items()},
                    "title": label,
                    "severity": severity,
                    "origin": origin,
                    "subject": subject,
                    "window_start": start.isoformat(),
                    "window_end": (start + WINDOW).isoformat(),
                    "detected_at": datetime.now(UTC).isoformat(),
                    "value": int(value),
                    "threshold": threshold,
                    "unit": unit,
                    "matching_records": int(row[2]),
                    "evidence": refs,
                }
                conn.execute(
                    alert_blocks.insert().values(
                        **scope,
                        height=height,
                        alert_key=key,
                        previous_hash=parent,
                        block_hash=digest([height, parent, record]),
                        record=record,
                    )
                )


def alert_list(conn, scope, before, limit):
    query = select(
        alert_blocks.c.height,
        alert_blocks.c.record.op("-")("evidence").label("record"),
        alert_blocks.c.block_hash,
    ).where(*scoped(alert_blocks, scope))
    if before:
        query = query.where(alert_blocks.c.height < before)
    return [
        dict(r)
        for r in conn.execute(
            query.order_by(alert_blocks.c.height.desc()).limit(limit)
        ).mappings()
    ]


def block_detail(conn, scope, height):
    row = (
        conn.execute(
            select(alert_blocks).where(
                *scoped(alert_blocks, scope), alert_blocks.c.height == height
            )
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    parent = (
        GENESIS
        if height == 1
        else conn.scalar(
            select(alert_blocks.c.block_hash).where(
                *scoped(alert_blocks, scope), alert_blocks.c.height == height - 1
            )
        )
    )
    record = row["record"]
    valid = parent == row["previous_hash"] and row["block_hash"] == digest(
        [height, parent, record]
    )
    expected = {ref["event_id"]: ref["sha256"] for ref in record["evidence"]}

    verified = 0
    evidence_details = {}
    for batch in batched(expected, 500):
        for eid, payload in conn.execute(
            select(telemetry.c.event_id, telemetry.c.payload).where(
                *scoped(telemetry, scope),
                telemetry.c.event_id.in_([UUID(key) for key in batch]),
            )
        ):
            if digest(payload) == expected[str(eid)]:
                verified += 1
                data = payload["data"]
                evidence_details[str(eid)] = {k: data[k] for k in (
                    "source_ip", "destination_ip", "destination_port", "audit_source", "audit_record"
                ) if k in data}
    return {
        "height": height,
        "record": record,
        "previous_hash": row["previous_hash"],
        "block_hash": row["block_hash"],
        "link_valid": valid,
        "verified_events": verified,
        "evidence_details": evidence_details,
    }


def traffic_minutes(conn, scope, now):
    minute = now.replace(second=0, microsecond=0)
    first = minute - timedelta(minutes=59)
    bucket = func.date_trunc("minute", telemetry.c.received_at)
    data = telemetry.c.payload["data"]
    hits = {
        t: (int(p), int(b))
        for t, p, b in conn.execute(
            select(
                bucket,
                func.sum(data["packet_count"].as_numeric(30, 0)),
                func.sum(data["byte_count"].as_numeric(30, 0)),
            )
            .where(
                *scoped(telemetry, scope),
                telemetry.c.received_at >= first,
                telemetry.c.received_at <= now,
                telemetry.c.payload["event_type"].astext == "network_flow",
            )
            .group_by(bucket)
        )
    }
    return [
        {
            "minute": t,
            "packets": hits.get(t, (0, 0))[0],
            "bytes": hits.get(t, (0, 0))[1],
        }
        for t in (first + timedelta(minutes=i) for i in range(60))
    ]
