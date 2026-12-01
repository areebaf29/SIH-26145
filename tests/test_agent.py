"""Exercise the endpoint runner with real local metrics and a lab HTTP receiver."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep

import pytest

from nexguard.events import telemetry_event_adapter

_SCOPE = [
    "--organization-id", "20000000-0000-4000-8000-000000000001",
    "--site-id", "20000000-0000-4000-8000-000000000002",
    "--source-id", "20000000-0000-4000-8000-000000000003",
]
_TOKEN = "disposable-test-token"


def stored_events(spool):
    with sqlite3.connect(spool) as connection:
        return [
            telemetry_event_adapter.validate_json(row[0])
            for row in connection.execute("SELECT payload FROM queue ORDER BY sequence")
        ]


@pytest.fixture
def run_agent():
    pytest.importorskip("psutil")

    def run(spool, *options, scope=None, token=None):
        env = os.environ.copy()
        env.pop("NEXGUARD_AGENT_TOKEN", None)
        if token is not None:
            env["NEXGUARD_AGENT_TOKEN"] = token
        command = [
            sys.executable, "-m", "nexguard.agent.cli", "--spool", str(spool),
            *(scope or _SCOPE), "--interval", "1", "--health-interval", "1", *options,
        ]
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
        return result, [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]

    return run


@contextmanager
def receiver(respond):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, self.headers["Authorization"], json.loads(body)))
            code, headers = respond(len(requests))
            self.send_response(code)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/telemetry", requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_collects_and_persists_bounded_queue(run_agent, tmp_path):
    spool = tmp_path / "agent.sqlite"
    result, health = run_agent(spool, "--samples", "2", "--max-events", "1")
    assert result.returncode == 0, result.stderr
    assert [entry["status"] for entry in health][0] == "started"
    assert any(entry["status"] == "running" for entry in health)
    assert health[-1]["status"] == "stopped"
    assert health[-1]["skipped_full"] == 1
    assert health[-1]["queued"] == 1
    assert health[-1]["oldest_queued_age_seconds"] >= 0
    observed, = stored_events(spool)
    assert observed.origin == "endpoint_agent"
    assert 0 <= observed.data.cpu_percent <= 100
    assert 0 <= observed.data.memory_percent <= 100
    assert observed.data.uptime_seconds >= 0
    assert result.stdout == ""

    restarted, health = run_agent(spool, "--samples", "1", "--max-events", "1")
    assert restarted.returncode == 0, restarted.stderr
    assert health[0]["queued"] == 1
    assert stored_events(spool) == [observed]
    changed = [*_SCOPE[:-1], "20000000-0000-4000-8000-000000000004"]
    rejected, health = run_agent(spool, "--samples", "1", scope=changed)
    assert rejected.returncode == 1
    assert "different scope" in health[-1]["message"]
    assert stored_events(spool) == [observed]


def test_restart_delivers_backlog_and_retries_same_event(run_agent, tmp_path):
    spool = tmp_path / "agent.sqlite"
    result, _ = run_agent(spool, "--samples", "1")
    assert result.returncode == 0, result.stderr
    previous, = stored_events(spool)

    def respond(number):
        return (503 if number == 1 else 204), {}

    with receiver(respond) as (url, requests):
        result, health = run_agent(
            spool, "--receiver", url, "--samples", "3", "--batch-size", "1", token=_TOKEN,
        )

    assert result.returncode == 0, result.stderr
    assert _TOKEN not in result.stderr
    assert health[0]["queued"] == 1
    assert any(item["status"] == "delivery_failed" and item["http_status"] == 503 for item in health)
    assert health[-1]["acknowledged"] >= 1
    assert requests[0] == requests[1]
    path, authorization, batch = requests[1]
    assert path == "/telemetry"
    assert authorization == f"Bearer {_TOKEN}"
    assert telemetry_event_adapter.validate_python(batch["events"][0]) == previous
    assert previous not in stored_events(spool)


def test_redirect_never_forwards_credentials_or_acknowledges(run_agent, tmp_path):
    spool = tmp_path / "agent.sqlite"
    with receiver(lambda _: (204, {})) as (other_url, unexpected):
        with receiver(lambda _: (307, {"Location": other_url})) as (url, requests):
            result, health = run_agent(spool, "--receiver", url, "--samples", "1", token=_TOKEN)
        assert requests and not unexpected

    assert result.returncode == 0, result.stderr
    assert health[-1]["queued"] == 1
    assert len(stored_events(spool)) == 1
    with receiver(lambda _: (204, {})) as (different_url, new_requests):
        result, health = run_agent(spool, "--receiver", different_url, "--samples", "1", token=_TOKEN)
    assert result.returncode == 1
    assert "different receiver" in health[-1]["message"]
    assert not new_requests


@pytest.mark.parametrize("url", [
    "http://example.test/events",
    "http://localhost/events",
    "https://user:secret@example.test/events",
    "https://example.test/events?token=secret",
    "https://example.test",
])
def test_rejects_unsafe_transport_configuration(run_agent, tmp_path, url):
    spool = tmp_path / "agent.sqlite"
    result, _ = run_agent(spool, "--receiver", url, "--samples", "1", token=_TOKEN)
    assert result.returncode == 2
    assert not spool.exists()


def test_refuses_receiver_without_token(run_agent, tmp_path):
    spool = tmp_path / "agent.sqlite"
    result, health = run_agent(spool, "--receiver", "https://example.test/events", "--samples", "1")
    assert result.returncode == 1
    assert "NEXGUARD_AGENT_TOKEN" in health[-1]["message"]
    assert not spool.exists()


def test_background_agent_recovers_after_forced_stop(run_agent, tmp_path):
    spool = tmp_path / "agent.sqlite"
    with subprocess.Popen(
        [sys.executable, "-m", "nexguard.agent.cli", "--spool", str(spool), *_SCOPE, "--interval", "1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as agent:
        try:
            deadline = monotonic() + 10
            while monotonic() < deadline:
                assert agent.poll() is None
                if spool.exists():
                    try:
                        events = stored_events(spool)
                    except sqlite3.OperationalError as error:
                        if "no such table" not in str(error):
                            raise
                    else:
                        if events:
                            break
                sleep(0.05)
            else:
                pytest.fail("background process never persisted a sample")
        finally:
            agent.kill()
            agent.communicate(timeout=5)

    result, health = run_agent(spool, "--samples", "1")
    assert result.returncode == 0, result.stderr
    assert health[0]["queued"] >= 1
    assert events[0] in stored_events(spool)
