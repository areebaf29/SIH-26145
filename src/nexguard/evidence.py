"""Export signed campaign evidence and verify it offline."""

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from hashlib import sha256
from itertools import batched
from pathlib import Path
from typing import BinaryIO
from tempfile import NamedTemporaryFile
from zipfile import BadZipFile, ZipFile

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from nexguard.campaigns import CampaignReport, MAX_REPORT_REFERENCES, WINDOW
from nexguard.config import Settings
from nexguard.database import database_engine, postgres_url, telemetry
from nexguard.events import NetworkFlowEvent, UtcTimestamp
from nexguard.features import feature_windows
from nexguard.rules import RulePolicy, evaluate_rules

PAYLOADS = ("campaigns.json", "events.jsonl")
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
MAX_PAYLOAD = 128 * 1024 * 1024
MAX_MANIFEST = 4096


class StoredEvidence(BaseModel):
    received_at: UtcTimestamp
    event: NetworkFlowEvent


def read_limited(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds the size limit")
    return data


def collect_events(report: CampaignReport) -> bytes:
    members = [member for campaign in report.campaigns for member in campaign.members]
    if not members:
        raise ValueError("campaign report contains no findings")
    reference_count = sum(len(member.event_ids) for member in members)
    if reference_count > MAX_REPORT_REFERENCES:
        raise ValueError("campaign report exceeds the evidence reference limit")
    ids = sorted({event_id for member in members for event_id in member.event_ids})
    scope = {key: getattr(report, key) for key in ("organization_id", "site_id", "source_id", "origin")}
    settings = Settings()
    if settings.database_url is None:
        raise ValueError("set NEXGUARD_DATABASE_URL before exporting evidence")
    engine = database_engine(postgres_url(settings.database_url.get_secret_value()))
    rows = {}
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            scoped_read = select(telemetry.c.event_id, telemetry.c.received_at, telemetry.c.payload).where(
                *(telemetry.c[key] == value for key, value in scope.items()),
                telemetry.c.observed_at >= report.start,
                telemetry.c.observed_at < report.end,
            )
            for batch in batched(ids, 1000):
                query = scoped_read.where(telemetry.c.event_id.in_(batch))
                for event_id, receipt, payload in connection.execute(query):
                    event = NetworkFlowEvent.model_validate(payload)
                    if event.event_id != event_id or any(getattr(event, key) != value for key, value in scope.items()):
                        raise ValueError("stored evidence payload does not match its record scope")
                    rows[event_id] = StoredEvidence(received_at=receipt, event=event)
    finally:
        engine.dispose()
    if set(rows) != set(ids):
        raise ValueError("one or more evidence events are missing from the report scope")
    output = bytearray()
    for event_id in ids:
        output.extend(rows[event_id].model_dump_json().encode() + b"\n")
        if len(output) > MAX_PAYLOAD:
            raise ValueError("event evidence exceeds the bundle size limit")

    policy = RulePolicy()
    for member in members:
        if not member.event_ids or len(set(member.event_ids)) != len(member.event_ids):
            raise ValueError("a finding has empty or duplicate evidence references")
        events = sorted((rows[event_id].event for event_id in member.event_ids),
                        key=lambda item: (item.observed_at, item.event_id))
        windows = list(feature_windows(events, WINDOW))
        if (len(windows) != 1 or windows[0].fingerprint.sha256 != member.fingerprint_sha256
                or member.finding not in evaluate_rules(windows[0], policy)):
            raise ValueError("stored evidence does not reproduce a campaign finding")
    return bytes(output)


def export_bundle(report_path: Path, key_path: Path, destination: Path) -> None:
    key = load_pem_private_key(read_limited(key_path, 16 * 1024), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    raw_report = read_limited(report_path, MAX_PAYLOAD)
    report = CampaignReport.model_validate_json(raw_report)
    payloads = {PAYLOADS[0]: raw_report, PAYLOADS[1]: collect_events(report)}
    manifest = json.dumps({
        "version": 1, "signature": "Ed25519", "hash": "SHA-256",
        "created_at": datetime.now(UTC).isoformat(),
        "files": {name: sha256(data).hexdigest() for name, data in payloads.items()},
    }, sort_keys=True, separators=(",", ":")).encode()
    signature = key.sign(manifest)
    if destination.exists():
        raise ValueError("destination already exists")
    with NamedTemporaryFile(dir=destination.parent, prefix=".evidence-", delete=False) as staged:
        path = Path(staged.name)
        try:
            with ZipFile(staged, "w") as bundle:
                for name, data in payloads.items():
                    bundle.writestr(name, data)
                bundle.writestr(MANIFEST, manifest)
                bundle.writestr(SIGNATURE, signature)
            staged.flush()
            os.fsync(staged.fileno())
            os.link(path, destination)
        finally:
            path.unlink(missing_ok=True)


def verify_bundle(path: Path | BinaryIO, key_path: Path) -> None:
    key = load_pem_public_key(read_limited(key_path, 16 * 1024))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("expected a trusted Ed25519 public key")
    with ZipFile(path) as bundle:
        names = bundle.namelist()
        expected = {*PAYLOADS, MANIFEST, SIGNATURE}
        if len(names) != len(expected) or set(names) != expected:
            raise ValueError("bundle has missing, duplicate or unexpected entries")
        if bundle.getinfo(MANIFEST).file_size > MAX_MANIFEST or bundle.getinfo(SIGNATURE).file_size != 64:
            raise ValueError("invalid manifest or signature size")
        raw_manifest = bundle.read(MANIFEST)
        key.verify(bundle.read(SIGNATURE), raw_manifest)
        manifest = json.loads(raw_manifest)
        if (
            not isinstance(manifest, dict) or manifest.get("version") != 1
            or manifest.get("signature") != "Ed25519" or manifest.get("hash") != "SHA-256"
            or not isinstance(manifest.get("files"), dict) or set(manifest["files"]) != set(PAYLOADS)
        ):
            raise ValueError("unsupported evidence manifest format")
        for name in PAYLOADS:
            if bundle.getinfo(name).file_size > MAX_PAYLOAD:
                raise ValueError("evidence entry exceeds the size limit")
            with bundle.open(name) as stream:
                digest = sha256()
                while block := stream.read(64 * 1024):
                    digest.update(block)
            if digest.hexdigest() != manifest["files"][name]:
                raise ValueError(f"evidence hash mismatch: {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="sign a new evidence ZIP from a campaign report")
    export.add_argument("report", type=Path)
    export.add_argument("--private-key", type=Path, required=True)
    export.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify", help="verify a ZIP using an independently trusted key")
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "export":
            export_bundle(args.report, args.private_key, args.output)
            print("Signed evidence bundle created")
        else:
            verify_bundle(args.bundle, args.public_key)
            print("Evidence signature and payload hashes verified")
    except InvalidSignature:
        print("Evidence check failed: invalid signature or wrong public key", file=sys.stderr)
        return 1
    except ValidationError:
        print("Evidence check failed: invalid campaign, stored event, or setting", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print("Evidence export failed: PostgreSQL read unavailable", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, RuntimeError, BadZipFile, UnsupportedAlgorithm) as error:
        print(f"Evidence check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
