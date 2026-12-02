"""Explainable, deterministic findings from authorized network feature windows."""

import json
from collections.abc import Iterator
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field

from nexguard.events import ContractModel, UtcTimestamp
from nexguard.features import FeatureWindow, FlowOrigin, window_start

PositiveInteger = Annotated[int, Field(strict=True, gt=0)]


class RulePolicy(ContractModel):
    version: Literal["1"] = "1"
    window_seconds: Annotated[int, Field(strict=True, ge=1, le=3600)] = 300
    min_distinct_destinations: PositiveInteger = 32
    min_distinct_destination_ports: PositiveInteger = 20
    min_source_bytes: PositiveInteger = 64 * 1024 * 1024


class Measurement(ContractModel):
    metric: Literal["distinct_destination_ips", "distinct_destination_ports", "byte_count"]
    observed: int
    operator: Literal[">="] = ">="
    threshold: int
    unit: Literal["addresses", "ports", "bytes"]


class FindingEvidence(ContractModel):
    feature_version: Literal["1"]
    feature_sha256: str
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    origin: FlowOrigin
    observed_source_ip: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp


class RuleFinding(ContractModel):
    finding_version: Literal["1"] = "1"
    finding_id: str
    rule_id: Literal["destination_fanout", "destination_port_fanout", "high_source_volume"]
    rule_version: Literal["1"] = "1"
    classification: Literal["needs_review"] = "needs_review"
    summary: str
    measurement: Measurement
    evidence: FindingEvidence


def _digest(value: dict) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(canonical.encode("utf-8")).hexdigest()


def feature_digest(window: FeatureWindow) -> str:
    """Identify the canonical feature record shared by findings and shadow scores."""
    return _digest(window.model_dump(mode="json"))


def _validate_window(feature: FeatureWindow, policy: RulePolicy) -> None:
    width = timedelta(seconds=policy.window_seconds)
    try:
        aligned = window_start(feature.window_start, width) == feature.window_start
    except OverflowError:
        aligned = False
    if feature.window_end - feature.window_start != width or not aligned:
        raise ValueError("feature window does not match the policy's aligned window length")

    try:
        ip_address(feature.observed_source_ip)
    except ValueError:
        raise ValueError("invalid observed source IP") from None

    data = feature.features
    if (
        data.packet_count < 0
        or data.byte_count < 0
        or not 1 <= data.distinct_destination_ips <= data.flow_records
        or not 0 <= data.flows_without_destination_port <= data.flow_records
        or not 0 <= data.distinct_destination_ports <= data.flow_records - data.flows_without_destination_port
        or sum(data.protocol_flow_counts.values()) != data.flow_records
        or any(not 0 <= protocol <= 255 or count < 1 for protocol, count in data.protocol_flow_counts.items())
    ):
        raise ValueError("feature counters are inconsistent")


def evaluate_rules(feature: FeatureWindow, policy: RulePolicy) -> Iterator[RuleFinding]:
    """Evaluate all rules against one feature window with its original scope."""
    _validate_window(feature, policy)
    data = feature.features
    checks = (
        ("destination_fanout", "distinct_destination_ips", data.distinct_destination_ips,
         policy.min_distinct_destinations, "addresses", "One observed source sent traffic to many destination addresses."),
        ("destination_port_fanout", "distinct_destination_ports", data.distinct_destination_ports,
         policy.min_distinct_destination_ports, "ports", "One observed source sent traffic to many destination ports."),
        ("high_source_volume", "byte_count", data.byte_count,
         policy.min_source_bytes, "bytes", "High IP-byte volume was observed from one source."),
    )
    evidence = None
    for rule_id, metric, observed, threshold, unit, summary in checks:
        if observed < threshold:
            continue
        if evidence is None:
            evidence = FindingEvidence(
                feature_version=feature.feature_version,
                feature_sha256=feature_digest(feature),
                organization_id=feature.organization_id,
                site_id=feature.site_id,
                source_id=feature.source_id,
                origin=feature.origin,
                observed_source_ip=feature.observed_source_ip,
                window_start=feature.window_start,
                window_end=feature.window_end,
            )
        yield RuleFinding(
            finding_id=_digest({
                "rule_id": rule_id,
                "rule_version": policy.version,
                "threshold": threshold,
                "feature_sha256": evidence.feature_sha256,
            }),
            rule_id=rule_id,
            rule_version=policy.version,
            summary=summary,
            measurement=Measurement(metric=metric, observed=observed, threshold=threshold, unit=unit),
            evidence=evidence,
        )
