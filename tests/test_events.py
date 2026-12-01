from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from nexguard.events import (
    EndpointMetricsEvent,
    NetworkFlowEvent,
    telemetry_event_adapter,
)


@pytest.fixture
def flow():
    return {
        "schema_version": "1",
        "event_id": str(uuid4()),
        "organization_id": str(uuid4()),
        "site_id": str(uuid4()),
        "source_id": str(uuid4()),
        "observed_at": "2026-12-02T08:30:00+05:30",
        "event_type": "network_flow",
        "origin": "passive_sensor",
        "data": {
            "source_ip": "2001:db8::1",
            "destination_ip": "2001:db8::2",
            "ip_protocol": 6,
            "source_port": 49152,
            "destination_port": 443,
            "packet_count": 2,
            "byte_count": 120,
        },
    }


def test_flow_normalizes_timestamp_and_round_trips(flow):
    event = telemetry_event_adapter.validate_python(flow)
    assert isinstance(event, NetworkFlowEvent)
    assert event.observed_at == datetime(2026, 12, 2, 3, tzinfo=UTC)
    wire = telemetry_event_adapter.dump_json(event)
    assert b"2026-12-02T03:00:00Z" in wire
    assert telemetry_event_adapter.validate_json(wire) == event


def test_replay_has_distinct_origin(flow):
    event = telemetry_event_adapter.validate_python(flow | {"origin": "pcap_replay"})
    assert event.origin == "pcap_replay"


def test_endpoint_uses_its_own_event_type(flow):
    metrics = {
        "event_type": "endpoint_metrics",
        "origin": "endpoint_agent",
        "data": {"cpu_percent": 3.5, "memory_percent": 40, "uptime_seconds": 60},
    }
    event = telemetry_event_adapter.validate_python(flow | metrics)
    assert isinstance(event, EndpointMetricsEvent)
    assert event.data.cpu_percent == 3.5


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", "2"),
        ("site_id", "unknown"),
        ("origin", "endpoint_agent"),
        ("event_type", "unsupported"),
        ("observed_at", "2026-12-02T08:30:00"),
        ("observed_at", 1796198400),
        ("observed_at", "1796198400"),
        ("ingested_at", "2026-12-02T03:00:02Z"),
    ],
)
def test_rejects_bad_envelope(flow, field, value):
    with pytest.raises(ValidationError):
        telemetry_event_adapter.validate_python(flow | {field: value})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("packet_count", -1),
        ("byte_count", "120"),
        ("destination_port", 65536),
        ("source_ip", "invalid"),
        ("source_ip", 123),
        ("payload", "raw data"),
    ],
)
def test_rejects_bad_network_data(flow, field, value):
    flow["data"][field] = value
    with pytest.raises(ValidationError):
        telemetry_event_adapter.validate_python(flow)
