"""Rule tests use generated summary records. No packets are sent."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID

import pytest

from nexguard.events import NetworkFlow, NetworkFlowEvent
from nexguard.features import feature_windows
from nexguard.rules import RulePolicy, evaluate_rules

_START = datetime(2026, 12, 2, 3, tzinfo=UTC)
_WIDTH = timedelta(minutes=5)


def lab_window(*, destinations=1, ports=1, total_bytes=600):
    records = max(destinations, ports)
    base_bytes, surplus = divmod(total_bytes, records)
    flows = [
        NetworkFlowEvent(
            schema_version="1", event_type="network_flow", origin="pcap_replay",
            event_id=UUID(int=index + 10), organization_id=UUID(int=1),
            site_id=UUID(int=2), source_id=UUID(int=3),
            observed_at=_START + timedelta(seconds=index),
            data=NetworkFlow(
                source_ip="192.0.2.1", destination_ip=f"198.51.100.{1 + index % destinations}",
                ip_protocol=6, destination_port=1000 + index % ports,
                packet_count=1, byte_count=base_bytes + (index < surplus),
            ),
        )
        for index in range(records)
    ]
    window, = feature_windows(flows, _WIDTH)
    return window


@pytest.mark.parametrize(
    ("inputs", "rule", "metric", "observed", "unit"),
    [
        ({"destinations": 32}, "destination_fanout", "distinct_destination_ips", 32, "addresses"),
        ({"ports": 20}, "destination_port_fanout", "distinct_destination_ports", 20, "ports"),
        ({"total_bytes": 64 * 1024 * 1024}, "high_source_volume", "byte_count", 64 * 1024 * 1024, "bytes"),
    ],
)
def test_rule_boundaries_and_evidence(inputs, rule, metric, observed, unit):
    window = lab_window(**inputs)
    finding, = evaluate_rules(window, RulePolicy())
    assert finding.rule_id == rule
    assert finding.classification == "needs_review"
    assert finding.measurement.model_dump() == {
        "metric": metric, "observed": observed, "operator": ">=", "threshold": observed, "unit": unit,
    }
    assert finding.evidence.observed_source_ip == window.observed_source_ip
    assert finding.evidence.organization_id == window.organization_id
    assert finding.evidence.site_id == window.site_id
    assert finding.evidence.source_id == window.source_id
    assert finding.evidence.origin == window.origin
    assert (finding.evidence.window_start, finding.evidence.window_end) == (_START, _START + _WIDTH)

    canonical = json.dumps(window.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    assert finding.evidence.feature_sha256 == sha256(canonical.encode()).hexdigest()
    assert next(evaluate_rules(window, RulePolicy())).model_dump_json() == finding.model_dump_json()


def test_benign_and_below_default_thresholds_emit_nothing():
    policy = RulePolicy()
    assert not list(evaluate_rules(lab_window(), policy))
    below = lab_window(destinations=31, ports=19, total_bytes=64 * 1024 * 1024 - 1)
    assert not list(evaluate_rules(below, policy))


def test_custom_policy_changes_reported_threshold_and_finding_identity():
    window = lab_window(destinations=32)
    default, = evaluate_rules(window, RulePolicy())
    tuned, = evaluate_rules(window, RulePolicy(min_distinct_destinations=20))
    assert tuned.measurement.threshold == 20
    assert tuned.evidence == default.evidence
    assert tuned.finding_id != default.finding_id


def test_rejects_inconsistent_counts_and_policy_window():
    window = lab_window()
    with pytest.raises(ValueError, match="window length"):
        list(evaluate_rules(window, RulePolicy(window_seconds=60)))

    bad_counts = window.features.model_copy(update={"distinct_destination_ips": 33})
    with pytest.raises(ValueError, match="inconsistent"):
        list(evaluate_rules(window.model_copy(update={"features": bad_counts}), RulePolicy()))


def _evaluate(path, *args):
    return subprocess.run(
        [sys.executable, "-m", "nexguard.rules_cli", str(path), *args],
        capture_output=True, text=True, timeout=15,
    )


def test_cli_exports_repeatable_findings_and_counts(tmp_path):
    path = tmp_path / "features.jsonl"
    path.write_text(
        lab_window().model_dump_json() + "\n" + lab_window(destinations=32).model_dump_json() + "\n",
        encoding="utf-8",
    )
    first = _evaluate(path)
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["rule_id"] == "destination_fanout"
    assert json.loads(first.stderr) == {"status": "completed", "feature_windows": 2, "findings": 1}
    assert _evaluate(path).stdout == first.stdout


def test_cli_rejects_bad_input_and_policy(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text("\n{", encoding="utf-8")
    failed = _evaluate(path)
    assert failed.returncode == 1
    assert failed.stdout == ""
    assert json.loads(failed.stderr)["message"] == "invalid feature record on line 2"

    policy = tmp_path / "policy.json"
    policy.write_text('{"min_source_bytes": 0}', encoding="utf-8")
    rejected = _evaluate(path, "--policy", str(policy))
    assert rejected.returncode == 1
    assert json.loads(rejected.stderr)["message"] == "invalid rule policy JSON"
