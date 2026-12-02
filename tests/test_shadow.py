import json
import subprocess
import sys
from pathlib import Path

from test_rules import lab_window

from nexguard.baseline import LabeledWindow
from nexguard.rules import RulePolicy, evaluate_rules

ARTIFACTS = Path(__file__).resolve().parents[1] / "dataset" / "phase7"


def shadow(source, *args):
    return subprocess.run(
        [sys.executable, "-m", "nexguard.shadow", "-", "--baseline",
         str(ARTIFACTS / "frozen-baseline.json"), *args],
        input=source, capture_output=True, text=True, timeout=15,
    )


def test_shadow_scores_labeled_stream_without_emitting_findings():
    normal = lab_window()
    positive = lab_window(destinations=32)
    source = "\n".join(
        LabeledWindow(window=window, anomalous=label).model_dump_json()
        for window, label in ((normal, False), (positive, True))
    )
    result = shadow(source, "--labeled", "--candidate", str(ARTIFACTS / "candidate-model.json"))
    assert result.returncode == 0, result.stderr
    first, second = map(json.loads, result.stdout.splitlines())
    summary = json.loads(result.stderr)
    assert first["mode"] == second["mode"] == summary["mode"] == "shadow"
    assert second["feature_sha256"] == next(evaluate_rules(positive, RulePolicy())).evidence.feature_sha256
    assert second["detectors"]["phase_6_rules"]["rule_ids"] == ["destination_fanout"]
    assert not first["detectors"]["phase_6_rules"]["would_flag"]
    assert summary["detectors"]["phase_6_rules"]["tp"] == summary["detectors"]["phase_6_rules"]["tn"] == 1
    assert first["artifact_sha256"] == summary["artifact_sha256"]
    assert "logistic_candidate" in first["detectors"]
    assert "observed_source_ip" not in first


def test_shadow_rejects_invalid_artifact_and_record(tmp_path):
    candidate = tmp_path / "candidate.json"
    candidate.write_text('{"candidate":"unexpected"}', encoding="utf-8")
    reject = shadow(lab_window().model_dump_json(), "--candidate", str(candidate))
    assert reject.returncode == 1 and not reject.stdout
    assert json.loads(reject.stderr)["message"] == "invalid LogisticCandidate artifact"
    reject = shadow("{}")
    assert reject.returncode == 1 and not reject.stdout
    assert json.loads(reject.stderr)["message"] == "invalid feature record on line 1"
