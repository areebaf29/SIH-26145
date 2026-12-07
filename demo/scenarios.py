"""Labeled offline inputs. Only the peer fixture contains recorded packet metadata."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5


def scenarios(scope):
    fixture = json.loads(Path(__file__).with_name("peer-metadata.json").read_bytes())
    namespace = UUID(scope["source_id"])

    def event(name, when, data, kind="network_flow"):
        return dict(
            scope,
            schema_version="1",
            event_id=str(uuid5(namespace, name)),
            origin="pcap_replay" if kind == "network_flow" else "endpoint_agent",
            event_type=kind,
            observed_at=when,
            data=data,
        )

    peer = [
        event(
            f"peer/{i}",
            row["observed_at"],
            {
                **{k: v for k, v in row.items() if k != "observed_at"},
                "ip_protocol": 6,
                "packet_count": 1,
            },
        )
        for i, row in enumerate(fixture)
    ]
    midpoint = datetime(2025, 1, 1, 0, 5, tzinfo=UTC)
    normal = [
        event(
            f"ordinary/{i}",
            midpoint.isoformat(),
            dict(peer[0]["data"], destination_port=443),
        )
        for i in range(60)
    ]
    auth = [
        event(
            f"signin/{i}",
            (midpoint + timedelta(seconds=i - 5)).isoformat(),
            {"source_ip": "192.0.2.3", "destination_ip": "192.0.2.4"},
            "authentication_failure",
        )
        for i in range(10)
    ]
    return [
        ("ordinary", normal, {}),
        (
            "recorded service access",
            peer,
            {"Restricted service access": [peer[0]["event_id"]]},
        ),
        (
            "late boundary crossing",
            auth[5:] + auth[:5],
            {"Possible brute force": [e["event_id"] for e in auth]},
        ),
        ("duplicate deliveries", peer + auth, {}),
    ]
