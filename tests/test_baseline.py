from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from nexguard.baseline import LabeledWindow, evaluate
from nexguard.features import FeatureWindow


def observation(index, packets, anomalous=False, *, site=2):
    start = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=5 * index)
    return LabeledWindow(
        anomalous=anomalous,
        window=FeatureWindow(
            organization_id=UUID(int=1), site_id=UUID(int=site),
            source_id=UUID(int=3), origin="pcap_replay",
            observed_source_ip="192.0.2.1", window_start=start,
            window_end=start + timedelta(minutes=5),
            features={
                "packet_count": packets, "byte_count": packets * 64,
                "flow_records": 1, "distinct_destination_ips": 1,
                "distinct_destination_ports": 1, "flows_without_destination_port": 0,
                "protocol_flow_counts": {6: 1}, "common_services": [],
            },
            fingerprint={"sha256": "0" * 64, "descriptor": {}},
        ),
    )


def test_baseline_uses_validation_for_threshold_and_scores_held_out_windows():
    result = evaluate(
        [observation(0, 10), observation(1, 900, True)],
        [observation(2, 20), observation(3, 800, True)],
        [observation(4, 100, True), observation(5, 20)],
        holdout="time",
    )
    assert result["threshold"] == 2
    assert result["test_confusion_matrix"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}


def test_baseline_rejects_temporal_and_site_overlap():
    with pytest.raises(ValueError, match="time splits"):
        evaluate([observation(1, 10)], [observation(0, 10)],
                 [observation(2, 10)], holdout="time")
    with pytest.raises(ValueError, match="site splits"):
        evaluate([observation(0, 10)], [observation(1, 10, site=4)],
                 [observation(2, 10)], holdout="site")
    assert evaluate([observation(0, 10)], [observation(0, 10, site=4)],
                    [observation(0, 10, site=5)], holdout="site")["test_windows"] == 1
