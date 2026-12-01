"""Verify feature-window boundaries, scoping, and fingerprint reproducibility."""

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

import pytest

from nexguard.events import NetworkFlow, NetworkFlowEvent
from nexguard.features import feature_windows

_START = datetime(2026, 12, 2, 3, 0, tzinfo=UTC)
_WIDTH = timedelta(minutes=5)
_ORGANIZATION = UUID(int=1)
_SITE = UUID(int=2)
_SOURCE = UUID(int=3)


def _flow(
    at=0, *, source="192.0.2.10", destination="192.0.2.11", port=443, protocol=6,
    packets=2, size=120, origin="passive_sensor", sensor=_SOURCE,
):
    return NetworkFlowEvent(
        schema_version="1",
        event_type="network_flow",
        origin=origin,
        event_id=uuid4(),
        organization_id=_ORGANIZATION,
        site_id=_SITE,
        source_id=sensor,
        observed_at=_START + timedelta(seconds=at),
        data=NetworkFlow(
            source_ip=source, destination_ip=destination, destination_port=port,
            ip_protocol=protocol, packet_count=packets, byte_count=size,
        ),
    )


def test_utc_windows_and_features_count_directional_flow_records():
    first, second = feature_windows([
        _flow(),
        _flow(100, destination="192.0.2.12", port=None, packets=1, size=40),
        _flow(299.999999, destination="192.0.2.12", port=53, protocol=17, packets=3, size=150),
        _flow(300, source="2001:db8::1", destination="2001:db8::2"),
    ], _WIDTH)

    assert (first.window_start, first.window_end) == (_START, _START + _WIDTH)
    assert first.features.model_dump() == {
        "flow_records": 3,
        "packet_count": 6,
        "byte_count": 310,
        "distinct_destination_ips": 2,
        "distinct_destination_ports": 2,
        "flows_without_destination_port": 1,
        "protocol_flow_counts": {6: 2, 17: 1},
        "common_services": [
            {"ip_protocol": 6, "destination_port": 443, "flow_records": 1},
            {"ip_protocol": 17, "destination_port": 53, "flow_records": 1},
        ],
    }
    assert second.window_start == first.window_end
    assert second.observed_source_ip == "2001:db8::1"
    assert second.features.flow_records == 1


def test_same_behavior_matches_after_ip_and_ephemeral_port_changes():
    windows = list(feature_windows([
        _flow(source="192.0.2.10", destination="192.0.2.21"),
        _flow(source="192.0.2.10", destination="192.0.2.22", port=50010, protocol=17),
        _flow(300, source="198.51.100.42", destination="198.51.100.44"),
        _flow(300, source="198.51.100.42", destination="198.51.100.45", port=51010, protocol=17),
        _flow(600, source="198.51.100.42", destination="198.51.100.44", port=53, protocol=17),
        _flow(600, source="198.51.100.42", destination="198.51.100.45", port=53, protocol=17),
    ], _WIDTH))
    first, renumbered, changed = windows
    assert first.observed_source_ip != renumbered.observed_source_ip
    assert first.fingerprint == renumbered.fingerprint
    assert first.fingerprint.sha256 != changed.fingerprint.sha256
    signature = first.fingerprint.model_dump(exclude={"sha256"})
    canonical = json.dumps(signature, sort_keys=True, separators=(",", ":"))
    assert first.fingerprint.sha256 == sha256(canonical.encode()).hexdigest()
    assert "192.0.2." not in canonical and "50010" not in canonical


def test_same_time_order_is_deterministic_and_sources_stay_separate():
    records = [
        _flow(),
        _flow(port=53, protocol=17),
        _flow(origin="pcap_replay"),
        _flow(sensor=UUID(int=4)),
    ]
    first = [window.model_dump_json() for window in feature_windows(records, _WIDTH)]
    again = [window.model_dump_json() for window in feature_windows(reversed(records), _WIDTH)]
    assert again == first
    assert len(first) == 3
    assert sorted(json.loads(record)["features"]["flow_records"] for record in first) == [1, 1, 2]


def test_empty_windows_emit_nothing_and_zero_counts_are_safe():
    assert list(feature_windows([], _WIDTH)) == []
    window, = feature_windows([_flow(packets=0, size=0, port=None)], _WIDTH)
    assert window.fingerprint.descriptor["bytes_per_packet_band"] == 0
    assert window.features.common_services == []


def test_limit_and_timestamp_regression_fail_explicitly():
    with pytest.raises(ValueError, match="event limit"):
        list(feature_windows([_flow(), _flow(1)], _WIDTH, max_window_events=1))
    with pytest.raises(ValueError, match="ordered"):
        list(feature_windows([_flow(1), _flow()], _WIDTH))


def test_unbounded_or_fractional_width_is_rejected():
    for width in (timedelta(0), timedelta(seconds=1.5), timedelta(hours=2)):
        with pytest.raises(ValueError, match="whole seconds"):
            list(feature_windows([_flow()], width))
