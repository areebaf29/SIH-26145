"""Verify PostgreSQL commits and the real producer paths against the enclave API."""

import json
import os
import secrets
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Thread
from time import monotonic, sleep
from uuid import uuid4

import pytest
import uvicorn
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select

from nexguard.api import create_app
from nexguard.database import database_engine, postgres_url, store_batch, telemetry
from nexguard.events import NetworkFlowEvent
from nexguard.ingestion import MAX_BATCH_BYTES, MAX_BATCH_EVENTS

ENDPOINT = "/v1/telemetry/endpoint"
PASSIVE = "/v1/telemetry/passive"


@pytest.fixture(scope="module")
def pg():
    value = os.environ.get("NEXGUARD_TEST_DATABASE_URL")
    if not value:
        pytest.skip("set NEXGUARD_TEST_DATABASE_URL to a disposable PostgreSQL database")
    with pytest.MonkeyPatch.context() as env:
        env.setenv("NEXGUARD_DATABASE_URL", value)
        config = Config("alembic.ini")
        command.upgrade(config, "head")
        command.check(config)
    engine = database_engine(postgres_url(value))
    try:
        yield value, engine
    finally:
        engine.dispose()


def _event(scope, origin):
    endpoint = origin == "endpoint_agent"
    return {
        **scope,
        "schema_version": "1",
        "event_id": str(uuid4()),
        "event_type": "endpoint_metrics" if endpoint else "network_flow",
        "origin": origin,
        "observed_at": datetime.now(UTC).isoformat(),
        "data": (
            {"cpu_percent": 11, "memory_percent": 42, "uptime_seconds": 60}
            if endpoint else
            {"source_ip": "192.0.2.10", "destination_ip": "192.0.2.11",
             "ip_protocol": 6, "source_port": 12345, "destination_port": 443,
             "packet_count": 1, "byte_count": 40}
        ),
    }


def _credential(origin):
    scope = {name: str(uuid4()) for name in ("organization_id", "site_id", "source_id")}
    token = secrets.token_urlsafe(32)
    config = {**scope, "origin": origin, "token_sha256": sha256(token.encode()).hexdigest()}
    return token, config, _event(scope, origin)


@pytest.fixture
def sources(pg, tmp_path, monkeypatch):
    endpoint = _credential("endpoint_agent")
    second = _credential("endpoint_agent")
    passive = _credential("pcap_replay")
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps([endpoint[1], second[1], passive[1]]), encoding="utf-8")
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    monkeypatch.setenv("NEXGUARD_INGEST_CREDENTIALS_FILE", str(path))
    return endpoint, second, passive


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


def _records(engine, event):
    with engine.connect() as connection:
        statement = select(telemetry).where(
            telemetry.c.organization_id == event["organization_id"],
            telemetry.c.site_id == event["site_id"],
            telemetry.c.source_id == event["source_id"],
        )
        return connection.execute(statement).mappings().all()


def test_rejects_unauthorized_scope_route_origin_and_invalid_bodies(pg, sources):
    (token, _, event), _, (passive_token, _, flow) = sources
    with TestClient(create_app()) as client:
        assert client.post(ENDPOINT, json={"events": [event]}).status_code == 401
        assert client.post(ENDPOINT, headers=_headers("invalid"), json={"events": [event]}).status_code == 401
        assert client.post(PASSIVE, headers=_headers(token), json={"events": [flow]}).status_code == 403
        assert client.post(ENDPOINT, headers=_headers(token), json={
            "events": [event, event | {"site_id": str(uuid4())}],
        }).status_code == 403
        assert client.post(PASSIVE, headers=_headers(passive_token), json={
            "events": [flow | {"origin": "passive_sensor"}],
        }).status_code == 403
        assert client.post(ENDPOINT, headers=_headers(token), content=b"{}").status_code == 415
        json_headers = _headers(token) | {"Content-Type": "application/json"}
        assert client.post(ENDPOINT, headers=json_headers, content=b"x" * (MAX_BATCH_BYTES + 1)).status_code == 413
        assert client.post(ENDPOINT, headers=json_headers, content=b"}").status_code == 422
        assert client.post(ENDPOINT, headers=_headers(token), json={"events": []}).status_code == 422
        assert client.post(ENDPOINT, headers=_headers(token), json={
            "events": [event] * (MAX_BATCH_EVENTS + 1),
        }).status_code == 422

    assert not _records(pg[1], event)
    assert not _records(pg[1], flow)


def test_persists_after_restart_and_rolls_back_conflicting_batch(pg, sources):
    (token, _, event), (other_token, _, other_event), _ = sources
    with TestClient(create_app()) as client:
        assert client.post(ENDPOINT, headers=_headers(token), json={"events": [event, event]}).status_code == 204

    original, = _records(pg[1], event)
    with TestClient(create_app()) as restarted:
        assert restarted.post(ENDPOINT, headers=_headers(token), json={"events": [event]}).status_code == 204
        changed = event | {"data": event["data"] | {"cpu_percent": 12}}
        response = restarted.post(ENDPOINT, headers=_headers(token), json={
            "events": [event | {"event_id": str(uuid4())}, changed],
        })
        assert response.status_code == 409
        assert restarted.post(ENDPOINT, headers=_headers(other_token), json={
            "events": [other_event | {"event_id": event["event_id"]}],
        }).status_code == 204

    persisted, = _records(pg[1], event)
    assert persisted == original
    assert persisted["payload"]["observed_at"].endswith("Z")
    assert persisted["received_at"].tzinfo is not None
    assert len(_records(pg[1], other_event)) == 1


def test_concurrent_overlapping_retries_are_idempotent(pg, sources):
    (token, _, event), _, _ = sources
    another = event | {"event_id": str(uuid4())}

    with TestClient(create_app()) as client, ThreadPoolExecutor(max_workers=2) as executor:
        def send(events):
            return client.post(ENDPOINT, headers=_headers(token), json={"events": events}).status_code

        first = executor.submit(send, [event, another])
        second = executor.submit(send, [another, event])
        assert (first.result(timeout=15), second.result(timeout=15)) == (204, 204)

    assert len(_records(pg[1], event)) == 2


def test_database_refusal_returns_retryable_status(pg, sources, monkeypatch):
    (token, _, event), _, _ = sources
    with socket.socket() as unused_port:
        unused_port.bind(("127.0.0.1", 0))
        unavailable = postgres_url(pg[0]).difference_update_query(("host", "port", "hostaddr")).set(
            host="127.0.0.1", port=unused_port.getsockname()[1],
        )
        monkeypatch.setenv("NEXGUARD_DATABASE_URL", unavailable.render_as_string(hide_password=False))
        with TestClient(create_app()) as client:
            response = client.post(ENDPOINT, headers=_headers(token), json={"events": [event]})
    assert response.status_code == 503
    assert response.json() == {"detail": "telemetry storage unavailable"}


@contextmanager
def _live_api():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_app(), log_level="warning"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 5
            while not server.started and thread.is_alive() and monotonic() < deadline:
                sleep(0.02)
            assert server.started
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive()


def _run_producer(module, options, token_env, token):
    result = subprocess.run(
        [sys.executable, "-m", module, *options],
        env=os.environ | {token_env: token}, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    return result


def test_real_agent_and_passive_uploader_store_events(pg, sources, tmp_path):
    pytest.importorskip("psutil")
    (endpoint_token, _, event), _, (passive_token, _, flow) = sources
    flows = tmp_path / "capture.jsonl"
    flows.write_text(json.dumps(flow) + "\n", encoding="utf-8")
    with _live_api() as api:
        for _ in range(2):
            uploaded = _run_producer("nexguard.sensor.upload", [
                str(flows), "--receiver", api + PASSIVE,
            ], "NEXGUARD_PASSIVE_TOKEN", passive_token)
            assert json.loads(uploaded.stdout)["acknowledged_events"] == 1

        report = _run_producer("nexguard.agent.cli", [
            "--spool", str(tmp_path / "agent.sqlite"), "--receiver", api + ENDPOINT,
            "--samples", "1", "--interval", "1", "--organization-id", event["organization_id"],
            "--site-id", event["site_id"], "--source-id", event["source_id"],
        ], "NEXGUARD_AGENT_TOKEN", endpoint_token)
        health = json.loads(report.stderr.splitlines()[-1])
        assert health["acknowledged"] == 1
        assert health["queued"] == 0

    saved_flow, = _records(pg[1], flow)
    saved_sample, = _records(pg[1], event)
    assert saved_flow["origin"] == "pcap_replay"
    assert saved_sample["origin"] == "endpoint_agent"
    assert saved_sample["payload"]["data"]["uptime_seconds"] >= 0


def test_feature_export_reads_scoped_flows_and_reproduces_the_same_output(pg, sources):
    _, _, (token, _, flow) = sources
    start = datetime(2026, 12, 2, 3, 0, tzinfo=UTC)
    end = start + timedelta(minutes=10)

    def sample(at, **changes):
        return flow | {"event_id": str(uuid4()), "observed_at": at.isoformat()} | changes

    recorded = sample(start)
    renumbered = sample(start + timedelta(minutes=5), data=flow["data"] | {
        "source_ip": "198.51.100.21", "destination_ip": "198.51.100.22",
    })
    upper_boundary = sample(end)
    with TestClient(create_app()) as client:
        response = client.post(PASSIVE, headers=_headers(token), json={
            "events": [upper_boundary, renumbered, recorded],
        })
        assert response.status_code == 204

    other_origin = sample(start + timedelta(seconds=1), origin="passive_sensor")
    other_scope = sample(start + timedelta(seconds=1), organization_id=str(uuid4()))
    store_batch(pg[1], [NetworkFlowEvent.model_validate(other_origin)])
    store_batch(pg[1], [NetworkFlowEvent.model_validate(other_scope)])

    command = [
        sys.executable, "-m", "nexguard.feature_export", "--origin", "pcap_replay",
        "--organization-id", flow["organization_id"], "--site-id", flow["site_id"],
        "--source-id", flow["source_id"], "--start", start.isoformat(), "--end", end.isoformat(),
    ]
    first = subprocess.run(command, capture_output=True, text=True, timeout=15)
    again = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert first.returncode == again.returncode == 0, (first.stderr, again.stderr)
    assert first.stdout == again.stdout
    assert json.loads(first.stderr) == {"status": "completed", "feature_windows": 2}

    original, moved = map(json.loads, first.stdout.splitlines())
    assert original["observed_source_ip"] != moved["observed_source_ip"]
    assert original["fingerprint"] == moved["fingerprint"]
    assert original["features"]["flow_records"] == moved["features"]["flow_records"] == 1
    assert moved["window_end"] == "2026-12-02T03:10:00Z"


def test_rule_finding_from_persisted_lab_traffic(pg, sources, tmp_path):
    _, _, (token, _, flow) = sources
    start = datetime(2026, 12, 2, 3, 0, tzinfo=UTC)
    measured = [
        flow | {
            "event_id": str(uuid4()),
            "observed_at": (start + timedelta(seconds=index)).isoformat(),
            "data": flow["data"] | {"destination_ip": f"198.51.100.{index}"},
        }
        for index in range(1, 33)
    ]
    benign = flow | {"observed_at": (start + timedelta(minutes=5)).isoformat()}
    with TestClient(create_app()) as client:
        response = client.post(PASSIVE, headers=_headers(token), json={"events": measured + [benign]})
        assert response.status_code == 204

    exported = subprocess.run([
        sys.executable, "-m", "nexguard.feature_export", "--origin", "pcap_replay",
        "--organization-id", flow["organization_id"], "--site-id", flow["site_id"],
        "--source-id", flow["source_id"], "--start", start.isoformat(),
        "--end", (start + timedelta(minutes=10)).isoformat(),
    ], capture_output=True, text=True, timeout=15)
    assert exported.returncode == 0, exported.stderr
    path = tmp_path / "features.jsonl"
    path.write_text(exported.stdout, encoding="utf-8")

    evaluated = subprocess.run([
        sys.executable, "-m", "nexguard.rules_cli", str(path),
    ], capture_output=True, text=True, timeout=15)
    assert evaluated.returncode == 0, evaluated.stderr
    assert json.loads(evaluated.stderr) == {"status": "completed", "feature_windows": 2, "findings": 1}
    finding = json.loads(evaluated.stdout)
    assert finding["rule_id"] == "destination_fanout"
    assert finding["measurement"]["observed"] == 32
    assert finding["evidence"]["source_id"] == flow["source_id"]
    assert finding["evidence"]["origin"] == "pcap_replay"
    assert finding["evidence"]["window_start"] == "2026-12-02T03:00:00Z"


@pytest.mark.skipif(os.name != "posix", reason="shadow follower uses POSIX directory locking")
def test_shadow_follower_checkpoint_and_candidate_rollback(pg, tmp_path, monkeypatch):
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    width = timedelta(minutes=5)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    _, source, payload = _credential("pcap_replay")
    for offset in (0, 2, 3):
        record = {
            **payload, "event_id": str(uuid4()),
            "observed_at": start + width * offset + timedelta(seconds=1),
        }
        store_batch(pg[1], [NetworkFlowEvent.model_validate(record)])
    baseline = "dataset/phase7/frozen-baseline.json"
    candidate = "dataset/phase7/candidate-model.json"
    with open(candidate, "rb") as stream:
        candidate_hash = sha256(stream.read()).hexdigest()

    output = tmp_path / "shadow"

    def run(bucket_count, *arguments):
        cmd = [sys.executable, "-m", "nexguard.shadow_follow",
               "--output", str(output), "--baseline", baseline,
               "--origin", "pcap_replay", "--start", start.isoformat(),
               "--until", (start + width * bucket_count).isoformat()]
        for name in ("organization_id", "site_id", "source_id"):
            cmd.extend(("--" + name.replace("_", "-"), source[name]))
        return subprocess.run([*cmd, *arguments], capture_output=True, text=True, timeout=15)

    assert run(1).returncode == 0
    initial, = sorted(output.glob("*.jsonl"))
    initial_bytes = initial.read_bytes()
    wrong = run(3, "--candidate", candidate, "--candidate-sha256", "0" * 64)
    assert wrong.returncode == 1 and "candidate hash does not match" in wrong.stderr
    assert sorted(output.glob("*.jsonl")) == [initial]

    with socket.socket() as unused_port, monkeypatch.context() as unavailable_env:
        unused_port.bind(("127.0.0.1", 0))
        unavailable = postgres_url(pg[0]).difference_update_query(("host", "port", "hostaddr")).set(
            host="127.0.0.1", port=unused_port.getsockname()[1],
        )
        unavailable_env.setenv("NEXGUARD_DATABASE_URL", unavailable.render_as_string(hide_password=False))
        failed = run(2)
    assert failed.returncode == 1 and "PostgreSQL read unavailable" in failed.stderr
    assert sorted(output.glob("*.jsonl")) == [initial]
    assert not (output / ".pending").exists()

    activated = run(3, "--candidate", candidate, "--candidate-sha256", candidate_hash)
    assert activated.returncode == 0, activated.stderr
    _, empty, scored = sorted(output.glob("*.jsonl"))
    empty_summary = json.loads(empty.read_text())
    assert empty_summary["windows"] == 0
    candidate_bytes = scored.read_bytes()
    score, summary = map(json.loads, candidate_bytes.splitlines())
    assert summary["windows"] == 1
    assert score["artifact_sha256"]["logistic_candidate"] == candidate_hash
    assert "logistic_candidate" in score["detectors"]

    rolled_back = run(4)
    assert rolled_back.returncode == 0, rolled_back.stderr
    *_, final = sorted(output.glob("*.jsonl"))
    score, summary = map(json.loads, final.read_text().splitlines())
    assert summary["windows"] == 1
    assert set(score["detectors"]) == {"frozen_baseline", "phase_6_rules"}
    assert initial.read_bytes() == initial_bytes
    assert scored.read_bytes() == candidate_bytes
    retried = run(4)
    assert retried.returncode == 0 and not retried.stdout
    assert not (output / ".pending").exists()


def test_dashboard_reads_only_configured_scope_and_shadow(pg, tmp_path, monkeypatch):
    from nexguard.dashboard import create_app as create_dashboard

    _, credentials, payload = _credential("pcap_replay")
    _, _, other_payload = _credential("pcap_replay")
    for record in (payload, other_payload):
        store_batch(pg[1], [NetworkFlowEvent.model_validate(record)])
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    password = secrets.token_urlsafe(32)
    monkeypatch.setenv("NEXGUARD_DASHBOARD_PASSWORD", password)
    monkeypatch.setenv("NEXGUARD_DASHBOARD_SHADOW_DIRECTORY", str(tmp_path))
    scope = {key: credentials[key] for key in ("organization_id", "site_id", "source_id")}
    for key, value in scope.items():
        monkeypatch.setenv("NEXGUARD_DASHBOARD_" + key.upper(), value)

    with TestClient(create_dashboard()) as client:
        assert client.get("/api/overview").status_code == 401
        assert client.get("/dashboard.js").status_code == 401
        auth = ("operator", password)
        page = client.get("/", auth=auth)
        assert page.status_code == 200 and "SOC overview" in page.text
        assert page.headers["cache-control"] == "no-store"
        assert client.get("/dashboard.js", auth=auth).status_code == 200
        empty_shadow = client.get("/api/overview", auth=auth).json()
        assert empty_shadow["shadow"]["status"] == "waiting"

        manifest = tmp_path / "run.json"
        manifest.write_text(json.dumps({"version": 1, **scope}))
        interval = {
            "status": "completed", "mode": "shadow", "windows": 1,
            "window_start": "2026-01-01T00:00:00Z", "window_end": "2026-01-01T00:05:00Z",
            "detectors": {"phase_6_rules": {"would_flag": 1}},
        }
        bucket = tmp_path / "20260101T000000Z.jsonl"
        bucket.write_text(json.dumps(interval) + "\n")
        overview = client.get("/api/overview", auth=auth).json()
        assert overview["scope"] == scope
        assert overview["telemetry"]["event_count"] == 1
        assert len(overview["telemetry"]["hours"]) == 24
        assert [row["event_id"] for row in overview["telemetry"]["recent_events"]] == [payload["event_id"]]
        assert overview["shadow"]["intervals"][0]["detectors"]["phase_6_rules"]["would_flag"] == 1
        assert overview["alerts"]["status"] == "available"

        manifest.write_text(json.dumps({"version": 1, **scope, "site_id": str(uuid4())}))
        assert client.get("/api/overview", auth=auth).json()["shadow"] == {"status": "scope_mismatch"}
        manifest.write_text(json.dumps({"version": 1, **scope}))
        bucket.write_text("unreadable")
        invalid_shadow = client.get("/api/overview", auth=auth).json()
        assert invalid_shadow["shadow"]["status"] == "unavailable"
        assert invalid_shadow["telemetry"]["event_count"] == 1

    monkeypatch.setenv("NEXGUARD_DASHBOARD_SOURCE_ID", str(uuid4()))
    with TestClient(create_dashboard()) as client:
        data = client.get("/api/overview", auth=auth).json()["telemetry"]
        assert data["status"] == "empty" and data["event_count"] == 0
        assert data["recent_events"] == [] and data["last_received"] is None


def test_campaign_reports_trace_and_amend_scoped_findings(pg, tmp_path, monkeypatch):
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    _, credentials, template = _credential("pcap_replay")
    start = datetime(2026, 1, 1, tzinfo=UTC)
    all_ids = []
    for minute, source_ip in ((0, "192.0.2.10"), (5, "192.0.2.11"), (45, "192.0.2.12")):
        # Identical independent descriptors across source address changes.
        batch = [
            NetworkFlowEvent.model_validate({
                **template, "event_id": str(uuid4()),
                "observed_at": start + timedelta(minutes=minute, seconds=1),
                "data": {
                    **template["data"], "source_ip": source_ip,
                    "destination_ip": f"198.51.100.{index + 1}",
                },
            })
            for index in range(32)
        ]
        all_ids.append({str(event.event_id) for event in batch})
        store_batch(pg[1], batch)

    other_source = batch[0].model_copy(update={"source_id": uuid4(), "event_id": uuid4()})
    store_batch(pg[1], [other_source])
    args = [
        sys.executable, "-m", "nexguard.campaigns", "build",
        "--origin", "pcap_replay", "--start", start.isoformat(),
        "--end", (start + timedelta(hours=1)).isoformat(),
    ]
    for key in ("organization_id", "site_id", "source_id"):
        args.extend(("--" + key.replace("_", "-"), credentials[key]))
    built = subprocess.run(args, capture_output=True, text=True, timeout=15, check=True)
    assert subprocess.run(args, capture_output=True, text=True, timeout=15, check=True).stdout == built.stdout
    raw = json.loads(built.stdout)
    first, second = raw["campaigns"]
    assert [len(campaign["members"]) for campaign in raw["campaigns"]] == [2, 1]
    before, moving = first["members"]
    assert before["fingerprint_sha256"] == moving["fingerprint_sha256"]
    for member, expected in zip([before, moving, second["members"][0]], all_ids, strict=True):
        assert set(member["event_ids"]) == expected

    report_file = tmp_path / "original.json"
    report_file.write_text(built.stdout, encoding="utf-8")
    correction = subprocess.run([
        sys.executable, "-m", "nexguard.campaigns", "amend", str(report_file),
        "--finding", moving["finding"]["finding_id"], "--to", "new",
        "--analyst", "lab operator", "--reason", "independent activity",
    ], capture_output=True, text=True, timeout=15, check=True)
    revised = json.loads(correction.stdout)
    assert len(revised["campaigns"]) == 3
    assert revised["campaigns"][0]["members"] == [before]
    assert revised["campaigns"][2]["members"] == [moving]
    change, = revised["amendments"]
    assert change["previous_campaign_id"] == first["campaign_id"]
    assert change["campaign_id"] == revised["campaigns"][2]["campaign_id"]
    assert change["reason"] == "independent activity"
    assert report_file.read_text(encoding="utf-8") == built.stdout

    revision_file = tmp_path / "revised.json"
    revision_file.write_text(correction.stdout, encoding="utf-8")
    move_back = subprocess.run([
        sys.executable, "-m", "nexguard.campaigns", "amend", str(revision_file),
        "--finding", moving["finding"]["finding_id"], "--to", first["campaign_id"],
        "--analyst", "lab operator", "--reason", "restored original grouping after review",
    ], capture_output=True, text=True, timeout=15, check=True)
    restored = json.loads(move_back.stdout)
    assert restored["campaigns"][0] == first
    assert restored["campaigns"][2]["members"] == []
    assert len(restored["amendments"]) == 2

    from cryptography.hazmat.primitives.serialization import (
        Encoding, NoEncryption, PrivateFormat, PublicFormat,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from zipfile import ZipFile

    bundle = tmp_path / "evidence.zip"
    signer = Ed25519PrivateKey.generate()
    private = tmp_path / "signing.pem"
    public = tmp_path / "trusted.pem"
    private.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public.write_bytes(signer.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    subprocess.run([
        sys.executable, "-m", "nexguard.evidence", "export", str(revision_file),
        "--private-key", str(private), "--output", str(bundle),
    ], capture_output=True, text=True, timeout=15, check=True)

    def verify(path, trusted=public):
        return subprocess.run([
            sys.executable, "-m", "nexguard.evidence", "verify", str(path),
            "--public-key", str(trusted),
        ], capture_output=True, text=True, timeout=15,
            env={key: value for key, value in os.environ.items() if key != "NEXGUARD_DATABASE_URL"})

    assert verify(bundle).returncode == 0
    with ZipFile(bundle) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    assert json.loads(files["campaigns.json"]) == revised
    assert {json.loads(line)["event"]["event_id"] for line in files["events.jsonl"].splitlines()} == set().union(*all_ids)

    wrong = tmp_path / "wrong.pem"
    wrong.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo,
    ))
    assert "invalid signature or wrong public key" in verify(bundle, wrong).stderr

    broken = tmp_path / "broken.zip"
    with ZipFile(broken, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data + b" " if name == "events.jsonl" else data)
    assert "evidence hash mismatch" in verify(broken).stderr
    with ZipFile(broken, "w") as archive:
        for name, data in files.items():
            if name != "events.jsonl":
                archive.writestr(name, data)
    assert "missing, duplicate or unexpected entries" in verify(broken).stderr

    # Publish the real signed bundle and exercise the analyst-facing download.
    from nexguard.dashboard import create_app as dashboard_app

    scope = {key: revised[key] for key in ("organization_id", "site_id", "source_id")}
    other = {**scope, "organization_id": str(uuid4())}
    records = []
    for name, assigned in (("first", scope), ("second", other)):
        password = secrets.token_urlsafe(32)
        records.append({**assigned, "username": name, "role": "exporter",
                        "token_sha256": sha256(password.encode()).hexdigest()})
        path = tmp_path / assigned["organization_id"] / assigned["site_id"] / (assigned["source_id"] + ".zip")
        path.parent.mkdir(parents=True)
        path.write_bytes(bundle.read_bytes())
        if name == "first":
            first_auth = (name, password)
        else:
            second_auth = (name, password)
    registry = tmp_path / "accounts.json"
    registry.write_text(json.dumps(records))
    monkeypatch.setenv("NEXGUARD_DASHBOARD_ACCOUNTS_FILE", str(registry))
    monkeypatch.setenv("NEXGUARD_DASHBOARD_EVIDENCE_DIRECTORY", str(tmp_path))
    monkeypatch.setenv("NEXGUARD_DASHBOARD_EVIDENCE_PUBLIC_KEY", str(public))
    with TestClient(dashboard_app()) as client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _ in range(8):
                good = pool.submit(client.get, "/api/evidence", auth=first_auth)
                misplaced = pool.submit(client.get, "/api/evidence", auth=second_auth)
                assert good.result().content == bundle.read_bytes()
                assert misplaced.result().status_code == 503
        assert client.get("/api/evidence", params=other, auth=first_auth).status_code == 403


def test_account_scope_and_upload_ownership(pg, tmp_path, monkeypatch):
    from nexguard.dashboard import create_app as dashboard_app
    import struct

    records = []
    auth = {}
    scopes = []
    events = []
    for org in range(2):
        _, _, event = _credential("pcap_replay")
        store_batch(pg[1], [NetworkFlowEvent.model_validate(event)])
        events.append(event["event_id"])
        scope = {key: event[key] for key in ("organization_id", "site_id", "source_id")}
        scopes.append(scope)
        for role in ("viewer", "uploader"):
            username = f"{role}{org}"
            password = secrets.token_urlsafe(32)
            auth[role, org] = (username, password)
            records.append({**scope, "username": username, "role": role,
                            "token_sha256": sha256(password.encode()).hexdigest()})
    registry = tmp_path / "accounts.json"
    registry.write_text(json.dumps(records))
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    monkeypatch.setenv("NEXGUARD_DASHBOARD_ACCOUNTS_FILE", str(registry))
    monkeypatch.setenv("NEXGUARD_DASHBOARD_PASSWORD", "legacy" * 5)

    with TestClient(dashboard_app()) as client:
        assert client.get("/", auth=("operator", "legacy" * 5)).status_code == 401
        for org in range(2):
            viewer = auth["viewer", org]
            overview = client.get("/api/overview", auth=viewer).json()
            assert overview["scope"] == scopes[org]
            assert [e["event_id"] for e in overview["telemetry"]["recent_events"]] == [events[org]]
            assert client.get("/api/overview", params=scopes[1-org], auth=viewer).status_code == 403
            assert client.post("/api/upload-jobs", auth=viewer).status_code == 403
            assert client.get("/api/evidence", auth=viewer).status_code == 403
        headers = {"Content-Type": "application/vnd.tcpdump.pcap"}
        upload = auth["uploader", 0]
        def submit(body):
            return client.post("/api/upload-jobs", auth=upload, headers=headers, content=body)
        assert submit(b"invalid").status_code == 422
        assert submit(bytes(1024 * 1024 + 1)).status_code == 413
        capture = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        capture += struct.pack("<IIII", 1, 0, 14, 14) + bytes(14)
        clock = 5000
        monkeypatch.setattr("nexguard.upload_jobs.monotonic", lambda: clock)
        response = submit(capture)
        assert response.status_code == 201
        result = response.json()
        assert (result["frames"], result["ip_frames"]) == (1, 0)
        url = "/api/upload-jobs/" + result["job_id"]
        assert client.get(url, auth=upload).json() == result
        assert client.get(url, auth=auth["uploader", 1]).status_code == 404
        assert client.get(url, auth=auth["viewer", 0]).status_code == 403
        other_upload = auth["uploader", 1]
        with ThreadPoolExecutor(max_workers=2) as pool:
            def create_job(credentials):
                response = client.post("/api/upload-jobs", content=capture, headers=headers, auth=credentials)
                assert response.status_code == 201
                return "/api/upload-jobs/" + response.json()["job_id"]

            first_job, other_job = pool.map(create_job, (upload, other_upload))
        for _ in range(31):
            assert submit(capture).status_code == 201
        assert client.get(url, auth=upload).status_code == 404
        assert client.get(first_job, auth=upload).status_code == 200
        assert client.get(other_job, auth=upload).status_code == 404
        clock += 3599
        assert client.get(other_job, auth=other_upload).status_code == 200
        clock += 1
        assert client.get(other_job, auth=other_upload).status_code == 404
        fresh_job = create_job(upload)

    with TestClient(dashboard_app()) as restarted:
        assert restarted.get(fresh_job, auth=upload).status_code == 404
        assert restarted.get("/api/overview", auth=auth["viewer", 0]).json()["scope"] == scopes[0]
        assert restarted.post("/api/upload-jobs", auth=auth["viewer", 0]).status_code == 403


def test_two_organization_replay_recovery(pg, tmp_path, monkeypatch):
    """Exercise two producers concurrently on both sides of a receiver restart."""
    import struct
    from nexguard.dashboard import create_app as dashboard_app

    size = 1000
    # Offline Ethernet, IPv4 and UDP. Each source port yields a distinct flow.
    prefix = bytes.fromhex("0000000000000000000000000800"
                           "4500001c0000000040110000c0000201c6336401")
    header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    capture = tmp_path / "synthetic.pcap"
    with capture.open("wb") as stream:
        stream.write(header)
        for index in range(size):
            packet = prefix + struct.pack("!HHHH", 10000 + index, 53, 8, 0)
            stream.write(struct.pack("<IIII", 1700000000, index, len(packet), len(packet)) + packet)

    registry, accounts, producers = [], [], []
    for index in range(2):
        token, credential, event = _credential("pcap_replay")
        scope = {key: event[key] for key in ("organization_id", "site_id", "source_id")}
        registry.append(credential)
        user = f"viewer{index}"
        password = secrets.token_urlsafe(32)
        accounts.append({**scope, "username": user, "role": "viewer",
                         "token_sha256": sha256(password.encode()).hexdigest()})
        args = [sys.executable, "-m", "nexguard.sensor.cli", "replay", str(capture)]
        for key, value in scope.items():
            args.extend(["--" + key.replace("_", "-"), value])
        replay = subprocess.run(args, capture_output=True, text=True, check=True, timeout=20)
        health = json.loads(replay.stderr)
        assert (health["frames_received"], health["frames_skipped"], health["events_emitted"]) == (size, 0, size)
        lines = replay.stdout.splitlines(keepends=True)
        expected = {json.loads(line)["event_id"] for line in lines}
        assert len(expected) == len(lines) == size
        half, full = (tmp_path / f"{index}-{label}.jsonl" for label in ("half", "full"))
        half.write_text("".join(lines[:size // 2]))
        full.write_text(replay.stdout)
        producers.append((token, scope, (user, password), half, full, expected))

    for variable, records in (("NEXGUARD_INGEST_CREDENTIALS_FILE", registry),
                              ("NEXGUARD_DASHBOARD_ACCOUNTS_FILE", accounts)):
        path = tmp_path / variable
        path.write_text(json.dumps(records))
        monkeypatch.setenv(variable, str(path))
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])

    def upload(producer, path, url):
        cmd = [sys.executable, "-m", "nexguard.sensor.upload", str(path), "--receiver", url + PASSIVE]
        return subprocess.run(cmd, env=os.environ | {"NEXGUARD_PASSIVE_TOKEN": producer[0]},
                              capture_output=True, text=True, timeout=60)

    def view(client, index):
        _, scope, auth, _, _, ids = producers[index]
        overview = client.get("/api/overview", auth=auth).json()
        assert overview["scope"] == scope
        assert overview["telemetry"]["status"] in {"available", "empty"}
        assert all(row["event_id"] in ids for row in overview["telemetry"]["recent_events"])
        assert client.get("/api/overview", params=producers[1-index][1], auth=auth).status_code == 403
        return overview["telemetry"]["event_count"]

    def deliver(client, pool, url, full):
        start = monotonic()
        uploads = [pool.submit(upload, p, p[4] if full else p[3], url) for p in producers]
        rounds = 0
        while True:
            list(pool.map(lambda idx: view(client, idx), range(2)))
            rounds += 1
            if all(future.done() for future in uploads):
                break
            sleep(0.02)
        for future in uploads:
            result = future.result()
            assert result.returncode == 0, result.stderr
            assert json.loads(result.stdout)["acknowledged_events"] == (size if full else size // 2)
        print(f"full_retry={full} wall_seconds={monotonic()-start:.3f} paired_read_rounds={rounds}")

    with ThreadPoolExecutor(max_workers=4) as pool, TestClient(dashboard_app()) as client:
        with _live_api() as url:
            deliver(client, pool, url, full=False)
        receipts = []
        for p in producers:
            result = upload(p, p[4], url)
            assert result.returncode == 1 and json.loads(result.stderr)["acknowledged_events"] == 0
            rows = _records(pg[1], p[1])
            assert len(rows) == size // 2
            receipts.append({row["event_id"]: row["received_at"] for row in rows})
        with _live_api() as restarted:
            deliver(client, pool, restarted, full=True)
        for index, p in enumerate(producers):
            rows = _records(pg[1], p[1])
            assert len(rows) == size and {str(row["event_id"]) for row in rows} == p[5]
            assert all(row["received_at"] == receipts[index][row["event_id"]]
                       for row in rows if row["event_id"] in receipts[index])
            assert view(client, index) == size


def test_alert_block_timeline_scope_and_integrity(pg, tmp_path, monkeypatch):
    from nexguard.dashboard import create_app as dashboard_app
    from nexguard.database import alert_blocks
    from sqlalchemy import update

    _, credentials, template = _credential("pcap_replay")
    scope = {k: template[k] for k in ("organization_id", "site_id", "source_id")}
    records = []
    secret = secrets.token_urlsafe(32)
    for user, org, password in (("one", scope["organization_id"], secret), ("two", str(uuid4()), secret+"2")):
        records.append({**scope, "organization_id": org, "role": "viewer", "username": user,
                        "token_sha256": sha256(password.encode()).hexdigest()})
    registry = tmp_path / "accounts.json"
    registry.write_text(json.dumps(records))
    monkeypatch.setenv("NEXGUARD_DASHBOARD_ACCOUNTS_FILE", str(registry))
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", pg[0])
    batch = [NetworkFlowEvent.model_validate({**template, "event_id": str(uuid4()),
             "data": {**template["data"], "destination_port": port}}) for port in range(20)]
    store_batch(pg[1], batch[:19])
    auth = ("one", secret)
    with TestClient(dashboard_app()) as client:
        assert client.get("/api/alerts", auth=auth).json() == []
        store_batch(pg[1], batch[19:])
        store_batch(pg[1], batch)
        alert, = client.get("/api/alerts", auth=auth).json()
        assert alert["record"]["title"] == "Possible port scan"
        assert client.get("/api/integrity",auth=auth).json()["height"] == 1
        path = "/api/alerts/1"
        detail = client.get(path, auth=auth).json()
        assert detail["verified_events"] == 20 and detail["link_valid"]
        timeline = client.get("/api/timeline", auth=auth).json()
        assert len(timeline) == 21 and timeline[0]["payload"]["event_type"] == "detection"
        cursor = timeline[9]
        assert client.get("/api/timeline", params={"before": cursor["received_at"], "event_id": cursor["cursor_id"]},
                          auth=auth).json() == timeline[10:]
        other = ("two", secret+"2")
        assert client.get(path, auth=other).status_code == 404
        assert client.get("/api/events/"+str(batch[0].event_id), auth=other).status_code == 404
        assert client.get("/api/timeline", auth=other).json() == []
        with pg[1].begin() as conn:
            conn.execute(update(alert_blocks).where(alert_blocks.c.source_id == batch[0].source_id)
                         .values(previous_hash="1"*64))
        assert client.get(path, auth=auth).json()["link_valid"] is False
        assert client.get("/api/integrity",auth=auth).json()["valid"] is False


def test_volume_and_authentication_failure_classifications(pg, sources):
    from nexguard.database import alert_blocks

    (token, _, endpoint), _, (_, _, flow) = sources
    scope = {k: endpoint[k] for k in ("organization_id", "site_id", "source_id")}
    failures = [{**scope, "schema_version":"1", "event_type":"authentication_failure", "origin":"endpoint_agent",
                 "event_id":str(uuid4()), "observed_at":endpoint["observed_at"],
                 "data":{"source_ip":"192.0.2.11","destination_ip":"192.0.2.20"}} for _ in range(10)]
    with TestClient(create_app()) as client:
        assert client.post(ENDPOINT, headers=_headers(token), json={"events": failures}).status_code == 204
        assert client.post(ENDPOINT, headers=_headers(token), json={"events": failures}).status_code == 204
    flows = [NetworkFlowEvent.model_validate({**flow, "event_id":str(uuid4()),
             "data":{**flow["data"], "source_ip":f"198.51.100.{i}", "byte_count":32*1024*1024}})
             for i in (1,2)]
    store_batch(pg[1], flows)
    with pg[1].connect() as conn:
        for source, title in ((scope["source_id"], "Possible brute force"),
                              (flow["source_id"], "Possible distributed DoS")):
            row, = conn.execute(select(alert_blocks.c.record).where(alert_blocks.c.source_id == source)).scalars()
            assert row["title"] == title
            assert row["matching_records"] == len(row["evidence"])


@pytest.mark.parametrize("split", [True, False])
def test_signin_sources_window_boundary_and_notification(pg, sources, split, tmp_path, monkeypatch):
    import io
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from uuid import UUID

    from nexguard.agent.signins import forward, journal_rows, windows_rows
    from nexguard.delivery import Delivery
    from nexguard.notify import main as notify

    (token, _, endpoint), _, _ = sources
    scope = {k: UUID(endpoint[k]) for k in ("organization_id", "site_id", "source_id")}
    mid = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
    first = mid - timedelta(seconds=1) if split else mid
    last = mid + timedelta(seconds=1)
    journal = [dict(_COMM="sshd", MESSAGE="Failed password for example from 192.0.2.9 port 54321 ssh2",
                    __CURSOR=str(i), __REALTIME_TIMESTAMP=str(int(first.timestamp()) * 1000000)) for i in range(5)]
    xml = "<Events>" + "".join(
        f'<Event><System><Channel>Security</Channel><Provider Name="Microsoft-Windows-Security-Auditing"/>'
        f'<EventID>4625</EventID><EventRecordID>{i}</EventRecordID><TimeCreated SystemTime="{last.isoformat()}"/>'
        '</System><EventData><Data Name="IpAddress">192.0.2.9</Data></EventData></Event>' for i in range(5)
    ) + "</Events>"
    with _live_api() as url:
        for _ in range(2):
            for name, rows in (("linux", journal_rows(map(json.dumps, journal))),
                               ("windows", windows_rows(io.BytesIO(xml.encode())))):
                forward(rows, scope, name, "192.0.2.10", mid - timedelta(minutes=5),
                        mid + timedelta(minutes=5), Delivery(url + ENDPOINT, token))
    from nexguard.monitoring import block_detail
    from nexguard.database import alert_blocks
    with pg[1].connect() as conn:
        detail = block_detail(conn, scope, 1)
        details = detail["evidence_details"].values()
        assert len(details) == 10 and all(item["audit_record"] for item in details)
        assert {item["audit_source"] for item in details} == {"linux_sshd_journal", "windows_security_4625"}
        alert, = conn.execute(select(alert_blocks.c.record).where(
            alert_blocks.c.source_id == scope["source_id"])).scalars()
    assert alert["title"] == "Possible brute force" and len(alert["evidence"]) == 10

    ids, attempts = set(), []
    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            key = self.headers["Idempotency-Key"]
            assert key == body["notification_id"] and body["scope"] == {k: str(v) for k,v in scope.items()}
            ids.add(key)
            attempts.append(key)
            # Simulate an outage after the recipient durably recorded the notice.
            self.send_response(503 if len(attempts) == 1 else 204)
            self.end_headers()

    receiver = HTTPServer(("127.0.0.1", 0), Receiver)
    thread = Thread(target=receiver.serve_forever, daemon=True)
    thread.start()
    try:
        state = tmp_path / "notify.db"
        base = ["notify", "--state", str(state)]
        monkeypatch.setenv("NEXGUARD_NOTIFY_TOKEN", "lab-token")
        cmd = base + ["run", "--once", "--receiver", f"http://127.0.0.1:{receiver.server_port}/alert"]
        for key, value in scope.items():
            cmd.extend(["--" + key.replace("_", "-"), str(value)])
        monkeypatch.setattr(sys, "argv", cmd)
        assert notify() == 1
        assert notify() == 0
        assert notify() == 0
        assert len(ids) == 1 and len(attempts) == 2
        monkeypatch.setattr(sys, "argv", base + ["ack", next(iter(ids))])
        assert notify() == 0
        import sqlite3
        with sqlite3.connect(state) as db:
            assert db.execute("SELECT count(*) FROM deliveries WHERE ack_at IS NOT NULL").fetchone() == (1,)
    finally:
        receiver.shutdown()
        receiver.server_close()
        thread.join()
