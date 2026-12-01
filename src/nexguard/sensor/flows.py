"""Aggregate directional flows into bounded windows and emit schema v1 events."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from nexguard.events import NetworkFlow, NetworkFlowEvent
from nexguard.sensor.frames import FlowKey, Frame, read_flow


@dataclass
class FlowTally:
    first_seen: datetime
    packet_count: int = 0
    byte_count: int = 0


class FlowBuffer:
    def __init__(
        self,
        *,
        scope: tuple[UUID, UUID, UUID],
        origin: Literal["pcap_replay", "passive_sensor"],
        event_id: Callable[[int], UUID],
        emit: Callable[[NetworkFlowEvent], None],
        window_seconds: int,
        max_flows: int,
    ):
        self._organization, self._site, self._source = scope
        self._origin = origin
        self._event_id = event_id
        self._emit = emit
        self._window_seconds = window_seconds
        self._max_flows = max_flows
        self._flows: dict[FlowKey, FlowTally] = {}
        self._window: int | None = None
        self.frames_received = 0
        self.frames_skipped = 0
        self.events_emitted = 0
        self.capacity_flushes = 0

    def advance(self, when: datetime) -> None:
        bucket = int(when.timestamp()) // self._window_seconds
        if bucket != self._window:
            self.flush()
            self._window = bucket

    def add(self, frame: Frame) -> None:
        self.frames_received += 1
        self.advance(frame.observed_at)
        flow = read_flow(frame)
        if flow is None:
            self.frames_skipped += 1
            return
        key, length = flow
        tally = self._flows.get(key)
        if tally is None:
            if len(self._flows) == self._max_flows:
                self.flush()
                self.capacity_flushes += 1
            tally = self._flows[key] = FlowTally(frame.observed_at)
        tally.first_seen = min(tally.first_seen, frame.observed_at)
        tally.packet_count += 1
        tally.byte_count += length

    def flush(self) -> None:
        for key, tally in self._flows.items():
            event = NetworkFlowEvent(
                schema_version="1",
                event_type="network_flow",
                origin=self._origin,
                event_id=self._event_id(self.events_emitted),
                organization_id=self._organization,
                site_id=self._site,
                source_id=self._source,
                observed_at=tally.first_seen,
                data=NetworkFlow(
                    source_ip=key.source_ip,
                    destination_ip=key.destination_ip,
                    ip_protocol=key.ip_protocol,
                    source_port=key.source_port,
                    destination_port=key.destination_port,
                    packet_count=tally.packet_count,
                    byte_count=tally.byte_count,
                ),
            )
            self._emit(event)
            self.events_emitted += 1
        self._flows.clear()
