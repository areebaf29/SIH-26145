"""Start a disposable, authenticated NexGuard peer-capture demonstration."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    PrivateFormat,
    NoEncryption,
)
from datetime import datetime, timedelta
from uuid import uuid4
from base64 import b64encode
from urllib.request import Request, urlopen

from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixture", type=Path, default=ROOT / "demo/peer-metadata.json"
    )
    parser.add_argument("--state", type=Path, default=ROOT / ".nexguard/peer-demo")
    parser.add_argument("--port", type=int, default=8101)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    if make_url(os.environ["NEXGUARD_DATABASE_URL"]).database != "nx_console_demo":
        parser.error("create and select the dedicated nx_console_demo database")
    rows = json.loads(args.fixture.read_text())
    destination = next(
        row["destination_ip"] for row in rows if row["destination_port"] == 80
    )
    os.umask(0o077)
    state = args.state.resolve()
    state.mkdir(mode=0o700, exist_ok=True, parents=True)
    profile = state / "profile.json"
    if not profile.exists():
        with profile.open("x") as stream:
            json.dump(
                {
                    "scope": {
                        k: str(uuid4())
                        for k in ("organization_id", "site_id", "source_id")
                    },
                    "viewer": secrets.token_urlsafe(24),
                    "sensor": secrets.token_urlsafe(32),
                },
                stream,
            )
    settings = json.loads(profile.read_text())
    scope = settings["scope"]

    def registry(path, secret, **extra):
        path.write_text(
            json.dumps(
                [
                    {
                        **scope,
                        **extra,
                        "token_sha256": hashlib.sha256(secret.encode()).hexdigest(),
                    }
                ]
            )
        )

    registry(state / "sources.json", settings["sensor"], origin="pcap_replay")
    registry(
        state / "accounts.json", settings["viewer"], username="demo", role="viewer"
    )
    env = os.environ | {
        "NEXGUARD_INGEST_CREDENTIALS_FILE": str(state / "sources.json"),
        "NEXGUARD_PASSIVE_TOKEN": settings["sensor"],
        "NEXGUARD_DASHBOARD_ACCOUNTS_FILE": str(state / "accounts.json"),
        "NEXGUARD_DASHBOARD_EVIDENCE_DIRECTORY": str(state / "published"),
        "NEXGUARD_DASHBOARD_EVIDENCE_PUBLIC_KEY": str(state / "trusted.pem"),
        "NEXGUARD_DASHBOARD_DEMO_FILE": str(state / "manifest.json"),
        "NEXGUARD_DASHBOARD_SHADOW_DIRECTORY": str(state / "shadow"),
        "NEXGUARD_RESTRICTED_TCP_SCOPE": "/".join(
            scope[k] for k in ("organization_id", "site_id", "source_id")
        ),
        "NEXGUARD_RESTRICTED_TCP_DESTINATION": destination,
    }
    children = []

    def launch(*cmd):
        child = subprocess.Popen(cmd, env=env, cwd=ROOT)
        children.append(child)
        return child

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    python = sys.executable
    subprocess.run(
        [python, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env, check=True
    )
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        receiver = launch(
            python,
            "-m",
            "uvicorn",
            "nexguard.api:create_app",
            "--factory",
            "--port",
            str(port),
            "--no-access-log",
        )
        address = f"http://127.0.0.1:{port}"
        for _ in range(50):
            if receiver.poll() is not None:
                raise RuntimeError("receiver stopped during startup")
            try:
                with urlopen(address + "/healthz", timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Receiver did not become ready")
        flags = [
            arg for k, v in scope.items() for arg in ("--" + k.replace("_", "-"), v)
        ]
        subprocess.run(
            [
                python,
                ROOT / "demo/import_peer.py",
                args.fixture.resolve(),
                "--manifest",
                state / "manifest.json",
                "--receiver",
                address + "/v1/telemetry/passive",
                *flags,
            ],
            check=True,
            env=env,
        )
        published = state / "published" / scope["organization_id"] / scope["site_id"]
        published.mkdir(parents=True, exist_ok=True)
        anchor = published / (scope["source_id"] + ".checkpoint.json")
        if not anchor.exists():
            signer = Ed25519PrivateKey.generate()
            with TemporaryDirectory() as tmp:
                key = Path(tmp) / "private.pem"
                key.write_bytes(
                    signer.private_bytes(
                        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                    )
                )
                subprocess.run(
                    [
                        python,
                        "-m",
                        "nexguard.checkpoint",
                        *flags,
                        "--private-key",
                        key,
                        "--output",
                        anchor,
                    ],
                    cwd=ROOT,
                    env=env,
                    check=True,
                )
            (state / "trusted.pem").write_bytes(
                signer.public_key().public_bytes(
                    Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
                )
            )
        times = [datetime.fromisoformat(row["observed_at"]) for row in rows]

        def bucket(t):
            return t.replace(minute=t.minute // 5 * 5, second=0, microsecond=0)

        shadow = (
            state
            / "shadow"
            / scope["organization_id"]
            / scope["site_id"]
            / scope["source_id"]
        )
        shadow.parent.mkdir(parents=True, exist_ok=True)
        models = ROOT / "dataset/phase7"

        def hash_file(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        follower = launch(
            python,
            "-m",
            "nexguard.shadow_follow",
            *flags,
            "--origin",
            "pcap_replay",
            "--start",
            bucket(min(times)).isoformat(),
            "--until",
            (bucket(max(times)) + timedelta(minutes=5)).isoformat(),
            "--output",
            shadow,
            "--settle-seconds",
            "0",
            "--baseline",
            models / "frozen-baseline.json",
            "--candidate",
            models / "candidate-model.json",
            "--candidate-sha256",
            hash_file(models / "candidate-model.json"),
            "--lightgbm",
            models / "lightgbm-model.json",
            "--lightgbm-sha256",
            hash_file(models / "lightgbm-model.json"),
        )
        dashboard = launch(
            python,
            "-m",
            "uvicorn",
            "nexguard.dashboard:create_app",
            "--factory",
            "--host",
            args.host,
            "--port",
            str(args.port),
        )
        url = f"http://{args.host}:{args.port}"
        auth = b64encode(("demo:" + settings["viewer"]).encode()).decode()
        for _ in range(100):
            if dashboard.poll() is not None:
                raise RuntimeError(f"Dashboard could not start on port {args.port}")
            try:
                with urlopen(Request(url + "/api/overview", headers={"Authorization": "Basic " + auth}), timeout=2) as response:
                    if json.load(response)["telemetry"]["status"] == "available":
                        break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Dashboard did not return the imported telemetry")
        print(
            f"Open {url}\nDashboard user: demo\nDashboard password: {settings['viewer']}",
            flush=True,
        )
        while dashboard.poll() is None:
            if follower.poll() not in (None, 0) or receiver.poll() is not None:
                raise RuntimeError("A demo service failed")
            time.sleep(1)
        if dashboard.returncode:
            raise RuntimeError("Dashboard failed")
    except KeyboardInterrupt:
        pass
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)


if __name__ == "__main__":
    main()
