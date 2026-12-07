"""Versioned metadata contract shared by NexGuard collectors and consumers."""

import re
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    IPvAnyAddress,
    TypeAdapter,
    field_validator,
)

_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


def require_timestamp(value: object) -> object:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and _TIMESTAMP.fullmatch(value):
        return value
    raise ValueError("expected an RFC 3339 timestamp with an explicit offset")


UtcTimestamp = Annotated[
    AwareDatetime,
    BeforeValidator(require_timestamp),
    AfterValidator(lambda value: value.astimezone(UTC)),
]
Counter = Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
Percentage = Annotated[float, Field(strict=True, ge=0, le=100)]


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EventEnvelope(ContractModel):
    schema_version: Literal["1"]
    event_id: UUID
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    observed_at: UtcTimestamp


class NetworkFlow(ContractModel):
    source_ip: IPvAnyAddress
    destination_ip: IPvAnyAddress
    ip_protocol: Annotated[int, Field(strict=True, ge=0, le=255)]
    source_port: Port | None = None
    destination_port: Port | None = None
    packet_count: Counter
    byte_count: Counter

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def require_ip_address(cls, value: object) -> object:
        if isinstance(value, (str, IPv4Address, IPv6Address)):
            return value
        raise ValueError("expected an IPv4 or IPv6 address string")


class NetworkFlowEvent(EventEnvelope):
    event_type: Literal["network_flow"]
    origin: Literal["passive_sensor", "pcap_replay"]
    data: NetworkFlow


class EndpointMetrics(ContractModel):
    cpu_percent: Percentage
    memory_percent: Percentage
    uptime_seconds: Counter


class EndpointMetricsEvent(EventEnvelope):
    event_type: Literal["endpoint_metrics"]
    origin: Literal["endpoint_agent"]
    data: EndpointMetrics


class AuthenticationFailure(ContractModel):
    source_ip: IPvAnyAddress
    destination_ip: IPvAnyAddress


class LoggedAuthenticationFailure(AuthenticationFailure):
    audit_source: Literal["linux_sshd_journal", "windows_security_4625"]
    audit_record: Annotated[str, Field(min_length=1, max_length=2048)]


class AuthenticationFailureEvent(EventEnvelope):
    event_type: Literal["authentication_failure"]
    origin: Literal["endpoint_agent"]
    data: LoggedAuthenticationFailure | AuthenticationFailure


TelemetryEvent = Annotated[
    NetworkFlowEvent | EndpointMetricsEvent | AuthenticationFailureEvent, Field(discriminator="event_type")
]
telemetry_event_adapter = TypeAdapter(TelemetryEvent)
