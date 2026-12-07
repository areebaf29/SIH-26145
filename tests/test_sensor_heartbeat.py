from datetime import UTC, datetime, timedelta
from uuid import uuid4

from nexguard.sensor.heartbeat import heartbeat_path, publish, snapshot


def test_heartbeat_lifecycle_and_source_isolation(tmp_path):
    scope = {k: uuid4() for k in ("organization_id", "site_id", "source_id")}
    now = datetime.now(UTC)
    assert snapshot(None, scope, now)["status"] == "unconfigured"
    assert snapshot(tmp_path, scope, now)["status"] == "waiting"
    publish(tmp_path, scope, 10, "running")
    health = snapshot(tmp_path, scope, datetime.now(UTC))
    assert health["status"] == "healthy"
    stamp = health["last_heartbeat"]
    assert snapshot(tmp_path, scope, stamp + timedelta(seconds=30))["status"] == "overdue"
    other = dict(scope, site_id=uuid4())
    assert snapshot(tmp_path, other, stamp)["status"] == "waiting"
    heartbeat_path(tmp_path, other).write_bytes(heartbeat_path(tmp_path, scope).read_bytes())
    assert snapshot(tmp_path, other, stamp) == {"status": "unavailable"}
    publish(tmp_path, scope, 10, "stopped")
    assert snapshot(tmp_path, scope, datetime.now(UTC))["status"] == "stopped"


def test_quiet_live_capture_publishes_status_without_producing_flows(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from io import StringIO
    from nexguard.sensor import cli

    scope = {k: uuid4() for k in ("organization_id", "site_id", "source_id")}
    args = cli._parser().parse_args([
        "live", "--interface", "test", "--health-seconds", "1", "--duration-seconds", "2",
        "--heartbeat-directory", str(tmp_path),
        *[arg for k, v in scope.items() for arg in ("--" + k.replace("_", "-"), str(v))],
    ])

    class QuietCapture:
        def read_counters(self):
            return 0, 0

        def receive(self):
            assert snapshot(tmp_path, scope, datetime.now(UTC))["status"] == "healthy"
            return None

    times = iter([0, 0, 1, 2])
    monkeypatch.setattr(cli, "monotonic", lambda: next(times))
    monkeypatch.setattr(cli.LinuxCapture, "open", lambda _: nullcontext(QuietCapture()))
    output = StringIO()
    cli._live(args, output)
    assert not output.getvalue()
    assert snapshot(tmp_path, scope, datetime.now(UTC))["status"] == "stopped"
