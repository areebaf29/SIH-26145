"""Exercise the actual packet socket on a disposable Linux loopback interface."""

import json
import os
import select
import socket
import subprocess
import sys
import time

import pytest

from nexguard.events import telemetry_event_adapter

pytestmark = pytest.mark.skipif(
    os.environ.get("NEXGUARD_LIVE_SMOKE") != "1",
    reason="requires an isolated Linux network namespace with CAP_NET_RAW",
)


def _capture_loopback():
    command = [
        sys.executable, "-m", "nexguard.sensor.cli", "live", "--interface", "lo",
        "--organization-id", "10000000-0000-4000-8000-000000000001",
        "--site-id", "10000000-0000-4000-8000-000000000002",
        "--source-id", "10000000-0000-4000-8000-000000000003",
        "--health-seconds", "1", "--window-seconds", "1", "--duration-seconds", "15",
    ]
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as sensor,
    ):
        try:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(1)
            readable, _, _ = select.select([sensor.stderr], [], [], 5)
            assert readable, "sensor did not report startup"
            start = json.loads(sensor.stderr.readline())
            assert start["status"] == "started", start
            for _ in range(16):
                sender.sendto(b"nexguard loopback test", receiver.getsockname())
                assert receiver.recv(64) == b"nexguard loopback test"
                time.sleep(0.15)

            sensor.terminate()
            output, diagnostics = sensor.communicate(timeout=5)
            assert sensor.returncode == 0, diagnostics
            events = [telemetry_event_adapter.validate_json(line) for line in output.splitlines()]
            observed = [
                event for event in events
                if event.data.destination_port == receiver.getsockname()[1]
            ]
            assert observed and all(event.origin == "passive_sensor" for event in observed)
            assert sum(event.data.packet_count for event in observed) == 16
            assert all(event.data.ip_protocol == 17 for event in observed)
            reports = [json.loads(line) for line in diagnostics.splitlines()]
            assert len([report for report in reports if report["status"] == "running"]) >= 2
            assert reports[-1]["status"] == "stopped"
            assert reports[-1]["socket_drops"] == 0
            assert reports[-1]["socket_packets"] >= 16
            assert reports[-1]["frames_received"] >= 16
            assert b"nexguard loopback test" not in output
            return {event.event_id for event in observed}
        finally:
            if sensor.poll() is None:
                sensor.kill()
                sensor.communicate(timeout=5)


def test_actual_live_capture_stops_and_restarts():
    first_run = _capture_loopback()
    second_run = _capture_loopback()
    assert first_run.isdisjoint(second_run)
