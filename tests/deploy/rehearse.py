"""Exercise only disposable CI hosts with synthetic replay and account fixtures."""

import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

app = Path("/opt/nexguard/current")
config = Path("/etc/nexguard")
scratch = Path(sys.argv[2]).resolve()
scratch.mkdir(exist_ok=True)
mode = sys.argv[1]
assert os.environ.get("GITHUB_ACTIONS") == "true", "disposable runner only"
accounts = json.loads((config / "accounts.json").read_text())
scope = {key: accounts[0][key] for key in ("organization_id", "site_id", "source_id")}


def run(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw).stdout


def password(user):
    # Public synthetic fixtures, valid only on the two disposable loopback listeners.
    return hashlib.sha256(("fixture/" + scope["organization_id"] + "/" + user).encode()).hexdigest()


def request(path, user, secret=None):
    auth = base64.b64encode(f"{user}:{secret or password(user)}".encode()).decode()
    req = urllib.request.Request("http://127.0.0.1:8101" + path, headers={"Authorization": "Basic " + auth})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_ready():
    for _ in range(50):
        try:
            if request("/api/overview", "unknown")[0] == 401:
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError("Dashboard failed to start")


def cli(name, *args, **kw):
    return run(app / ".venv/bin" / name, *args, **kw)


wait_ready()
if mode == "source":
    initial = json.loads(Path("/root/nexguard-initial.json").read_text())
    assert request("/api/overview", "viewer", initial["viewer"])[0] == 200
    for account in accounts:
        account["token_sha256"] = hashlib.sha256(password(account["username"]).encode()).hexdigest()
    (config / "accounts.json").write_text(json.dumps(accounts))
    run("systemctl", "restart", "nexguard-dashboard")
    wait_ready()
    flags = [item for key, value in scope.items() for item in ("--" + key.replace("_", "-"), value)]
    capture = scratch / "demo.pcap"
    with capture.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(1, 33):
            frame = (bytes.fromhex("00000000000000000000000008004500001c0000000040110000c0000201")
                     + bytes((198, 51, 100, i)) + struct.pack("!HHHH", 12345, 53, 8, 0))
            stream.write(struct.pack("<IIII", 1767225600, i, len(frame), len(frame)) + frame)
    flows = scratch / "flows.jsonl"
    flows.write_bytes(cli("nexguard-sensor", "replay", capture, *flags))
    ids = sorted(json.loads(line)["event_id"] for line in flows.read_text().splitlines())
    assert len(set(ids)) == len(ids) == 32
    cli("nexguard-upload-flows", flows, "--receiver", "http://127.0.0.1:8100/v1/telemetry/passive",
        env=os.environ | {"NEXGUARD_PASSIVE_TOKEN": initial["sensor"]})
    signer = scratch / "private.pem"
    run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", signer)
    run("openssl", "pkey", "-in", signer, "-pubout", "-out", config / "trusted.pem")
    (config / "trusted.pem").chmod(0o644)
    env = os.environ | {"NEXGUARD_DATABASE_URL": "postgresql+psycopg:///nexguard"}
    report = scratch / "campaigns.json"
    report.write_bytes(run("runuser", "-u", "nxdash", "--", app / ".venv/bin/nexguard-campaigns", "build", *flags, "--origin", "pcap_replay",
                           "--start", "2026-01-01T00:00:00Z", "--end", "2026-01-01T00:05:00Z", env=env))
    publish = Path("/var/lib/nexguard/evidence") / scope["organization_id"] / scope["site_id"]
    publish.mkdir(parents=True)
    bundle = publish / (scope["source_id"] + ".zip")
    # Disposable signer workspace; the deployed web processes never read the signing key.
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "signing.pem").write_bytes(signer.read_bytes())
        (work / "report.json").write_bytes(report.read_bytes())
        run("chown", "-R", "postgres:postgres", tmp)
        run("runuser", "-u", "postgres", "--", app / ".venv/bin/nexguard-evidence", "export",
            work / "report.json", "--private-key", work / "signing.pem", "--output", work / "bundle.zip", env=env)
        bundle.write_bytes((work / "bundle.zip").read_bytes())
    signer.unlink()
    run("chown", "-R", "root:nxdash", "/var/lib/nexguard/evidence")
    run("chmod", "-R", "u=rwX,g=rX,o=", "/var/lib/nexguard/evidence")
else:
    assert mode == "restore"

# Query via the service's actual reader role to check all event IDs and receipt times.
rows = run("runuser", "-u", "nxdash", "--", "psql", "-XAt", "-d", "nexguard", "-c",
           "SELECT event_id,received_at FROM telemetry_events ORDER BY event_id").decode().splitlines()
assert len(rows) == 32
status, overview = request("/api/overview", "viewer")
assert status == 200 and json.loads(overview)["scope"] == scope
assert json.loads(overview)["telemetry"]["event_count"] == 32
assert request("/api/evidence", "viewer")[0] == 403
assert request("/api/overview?organization_id=00000000-0000-4000-8000-000000000000", "viewer")[0] == 403
status, archive = request("/api/evidence", "exporter")
assert status == 200
download = scratch / "download.zip"
download.write_bytes(archive)
cli("nexguard-evidence", "verify", download, "--public-key", config / "trusted.pem")
observed = {"receipts": rows, "zip_sha256": hashlib.sha256(archive).hexdigest(),
            "sources_sha256": hashlib.sha256((config / "sources.json").read_bytes()).hexdigest()}
expected = scratch / "expected.json"
if mode == "source":
    assert [row.split("|")[0] for row in rows] == ids
    expected.write_text(json.dumps(observed))
else:
    assert json.loads(expected.read_text()) == observed
run(app / "deploy/monitor")
run("systemctl", "stop", "nexguard-ingest")
try:
    assert subprocess.run([app / "deploy/monitor"], capture_output=True).returncode != 0
finally:
    run("systemctl", "start", "nexguard-ingest")
for _ in range(30):
    if subprocess.run([app / "deploy/monitor"], capture_output=True).returncode == 0:
        break
    time.sleep(0.2)
else:
    raise RuntimeError("Service health failed to recover")
print(mode, "verified 32 receipts, dashboard permissions, signed download and outage recovery")
