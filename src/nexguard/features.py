"""Deterministic feature windows and IP-independent behaviour descriptors."""

import json
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

from nexguard.events import NetworkFlow, NetworkFlowEvent, UtcTimestamp

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_WINDOW_EVENTS = 250_000
_COMMON_SERVICE_LIMIT = 8
FlowOrigin = Literal["passive_sensor", "pcap_replay"]
_StreamKey = tuple[UUID, UUID, UUID, FlowOrigin, str]


class ServiceCount(BaseModel):
    ip_protocol: int
    destination_port: int
    flow_records: int


class NetworkFeatures(BaseModel):
    flow_records: int
    packet_count: int
    byte_count: int
    distinct_destination_ips: int
    distinct_destination_ports: int
    flows_without_destination_port: int
    protocol_flow_counts: dict[int, int]
    common_services: list[ServiceCount]


class BehaviourFingerprint(BaseModel):
    version: Literal["1"] = "1"
    sha256: str
    descriptor: dict


class FeatureWindow(BaseModel):
    feature_version: Literal["1"] = "1"
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    origin: FlowOrigin
    observed_source_ip: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    features: NetworkFeatures
    fingerprint: BehaviourFingerprint


def window_start(observed: datetime, width: timedelta) -> datetime:
    return _EPOCH + ((observed - _EPOCH) // width) * width


def _shares(count: int, total: int) -> int:
    # Quantize shares in five percentage-point increments.
    return count * 20 // total if total else 0


def _ratio_band(numerator: int, denominator: int) -> int:
    return (numerator // denominator).bit_length() if denominator else 0


@dataclass
class _Accumulator:
    flow_records: int = 0
    packet_count: int = 0
    byte_count: int = 0
    destinations: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    no_port: int = 0
    protocols: Counter[int] = field(default_factory=Counter)
    services: Counter[tuple[int, int]] = field(default_factory=Counter)
    ephemeral: Counter[int] = field(default_factory=Counter)

    def add(self, flow: NetworkFlow) -> None:
        self.flow_records += 1
        self.packet_count += flow.packet_count
        self.byte_count += flow.byte_count
        self.destinations.add(str(flow.destination_ip))
        self.protocols[flow.ip_protocol] += 1
        port = flow.destination_port
        if port is None:
            self.no_port += 1
        else:
            self.ports.add(port)
            self.services[flow.ip_protocol, port] += 1
            if port >= 49152:
                self.ephemeral[flow.ip_protocol] += 1

    def summary(self) -> NetworkFeatures:
        services = sorted(self.services.items(), key=lambda item: (-item[1], *item[0]))
        return NetworkFeatures(
            flow_records=self.flow_records,
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            distinct_destination_ips=len(self.destinations),
            distinct_destination_ports=len(self.ports),
            flows_without_destination_port=self.no_port,
            protocol_flow_counts=dict(sorted(self.protocols.items())),
            common_services=[
                ServiceCount(ip_protocol=protocol, destination_port=port, flow_records=count)
                for (protocol, port), count in services[:_COMMON_SERVICE_LIMIT]
            ],
        )

    def fingerprint(self, width: timedelta) -> BehaviourFingerprint:
        total = self.flow_records
        fixed_services = [(key, count) for key, count in self.services.items() if key[1] < 49152]
        top_services = sorted(fixed_services, key=lambda item: (-item[1], *item[0]))[:_COMMON_SERVICE_LIMIT]
        descriptor = {
            "window_seconds": width // timedelta(seconds=1),
            "destination_count_band": len(self.destinations).bit_length(),
            "packets_per_flow_band": _ratio_band(self.packet_count, total),
            "bytes_per_packet_band": _ratio_band(self.byte_count, self.packet_count),
            "no_destination_port_share": _shares(self.no_port, total),
            "protocol_shares": [[proto, _shares(count, total)] for proto, count in sorted(self.protocols.items())],
            "fixed_service_shares": [
                [proto, port, _shares(count, total)] for (proto, port), count in sorted(top_services)
            ],
            "ephemeral_service_shares": [
                [proto, _shares(count, total)] for proto, count in sorted(self.ephemeral.items())
            ],
        }
        canonical = json.dumps({"version": "1", "descriptor": descriptor}, sort_keys=True, separators=(",", ":"))
        return BehaviourFingerprint(sha256=sha256(canonical.encode("utf-8")).hexdigest(), descriptor=descriptor)


def _finish(
    groups: dict[_StreamKey, _Accumulator], start: datetime, width: timedelta,
) -> Iterator[FeatureWindow]:
    for (organization, site, source, origin, address), summary in sorted(groups.items()):
        yield FeatureWindow(
            organization_id=organization,
            site_id=site,
            source_id=source,
            origin=origin,
            observed_source_ip=address,
            window_start=start,
            window_end=start + width,
            features=summary.summary(),
            fingerprint=summary.fingerprint(width),
        )


def feature_windows(
    records: Iterable[NetworkFlowEvent], width: timedelta, *, max_window_events: int = _MAX_WINDOW_EVENTS,
) -> Iterator[FeatureWindow]:
    """Summarize a stream ordered by observed time, keeping one window in memory."""
    if not timedelta(seconds=1) <= width <= timedelta(hours=1) or width.microseconds:
        raise ValueError("feature window must be 1–3600 whole seconds")
    if max_window_events < 1:
        raise ValueError("feature window limit must be positive")

    groups: dict[_StreamKey, _Accumulator] = {}
    current = previous = None
    event_count = 0
    for event in records:
        if previous is not None and event.observed_at < previous:
            raise ValueError("flow records must be ordered by observation time")
        previous = event.observed_at
        start = window_start(event.observed_at, width)
        if start != current:
            if current is not None:
                yield from _finish(groups, current, width)
            groups.clear()
            current = start
            event_count = 0
        event_count += 1
        if event_count > max_window_events:
            raise ValueError("feature window exceeds its event limit; try a smaller window")
        key = (
            event.organization_id, event.site_id, event.source_id,
            event.origin, str(event.data.source_ip),
        )
        if key not in groups:
            groups[key] = _Accumulator()
        groups[key].add(event.data)
    if current is not None:
        yield from _finish(groups, current, width)
