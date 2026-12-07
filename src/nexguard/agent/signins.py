"""Forward failed remote sign-in metadata from a locally authorized OS audit log."""

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID, uuid5
from xml.etree import ElementTree

from nexguard.delivery import Delivery, receiver_url
from nexguard.events import AuthenticationFailureEvent

SSH_FAILURE = re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam) for .+ from (\S+) port \d+(?: |$)")
KEYS = ("organization_id", "site_id", "source_id")


def journal_rows(stream):
    for line in stream:
        row = json.loads(line)
        if row.get("_COMM") not in ("sshd", "sshd-session"):
            continue
        match = SSH_FAILURE.match(row.get("MESSAGE", ""))
        if match:
            stamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(row["__REALTIME_TIMESTAMP"]))
            yield row["__CURSOR"], stamp, match[1]


def windows_rows(stream):
    for _, event in ElementTree.iterparse(stream, events=("end",)):
        if event.tag.split("}")[-1] != "Event":
            continue
        system = event.find("{*}System")
        if (system is not None and system.findtext("{*}EventID") == "4625"
                and system.findtext("{*}Channel") == "Security"
                and system.find("{*}Provider").get("Name") == "Microsoft-Windows-Security-Auditing"):
            ip = event.find(".//{*}Data[@Name='IpAddress']")
            if ip is not None and ip.text:
                stamp = datetime.fromisoformat(system.find("{*}TimeCreated").get("SystemTime"))
                yield system.findtext("{*}EventRecordID"), stamp, ip.text
        event.clear()


def read_native(platform, start, end):
    if platform == "linux":
        cmd = ["journalctl", "--no-pager", "--quiet", "-o", "json",
               "--since", "@" + str(start.timestamp()), "--until", "@" + str(end.timestamp()),
               "_COMM=sshd", "_COMM=sshd-session"]
        reader = journal_rows
    else:
        first, last = (t.isoformat(timespec="milliseconds").replace("+00:00", "Z") for t in (start, end))
        query = f"*[System[EventID=4625 and TimeCreated[@SystemTime >= '{first}' and @SystemTime < '{last}']]]"
        cmd = ["wevtutil", "qe", "Security", "/q:" + query, "/f:xml", "/e:Events", "/uni:true"]
        reader = windows_rows
    with tempfile.TemporaryFile() as output:
        subprocess.run(cmd, stdout=output, check=True, timeout=60)
        if not output.tell():
            return
        output.seek(0)
        yield from reader(output)


def forward(rows, scope, platform, destination, start, end, delivery):
    batch = []
    def send():
        if delivery.post(batch) not in (200, 204):
            raise OSError("endpoint intake did not acknowledge the batch")
        batch.clear()

    for native_id, stamp, address in rows:
        if not start <= stamp < end:
            continue
        try:
            source = ip_address(address)
        except ValueError:
            continue
        if source.is_unspecified or source.is_loopback:
            continue
        key = f"{scope['organization_id']}/{scope['site_id']}/{platform}/{native_id}/{stamp.isoformat()}"
        event = AuthenticationFailureEvent(
            **scope, schema_version="1", origin="endpoint_agent", event_type="authentication_failure",
            event_id=uuid5(scope["source_id"], key), observed_at=stamp,
            data=dict(source_ip=str(source), destination_ip=str(destination), audit_record=native_id,
                      audit_source="linux_sshd_journal" if platform == "linux" else "windows_security_4625"),
        )
        batch.append(event.model_dump_json())
        if len(batch) == 50:
            send()
    if batch:
        send()


def timestamp(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("start time requires a UTC offset")
    return stamp.astimezone(UTC).replace(microsecond=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for k in KEYS:
        parser.add_argument("--" + k.replace("_", "-"), type=UUID, required=True)
    parser.add_argument("--platform", choices=("linux", "windows"), required=True)
    parser.add_argument("--destination-ip", type=ip_address, required=True)
    parser.add_argument("--receiver", type=receiver_url, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--start", type=timestamp, required=True, help="first authorized observation time")
    parser.add_argument("--once", action="store_true", help="catch up through startup time then exit")
    args = parser.parse_args()
    scope = {k: getattr(args, k) for k in KEYS}
    binding = json.dumps([*[str(scope[k]) for k in KEYS], args.platform, str(args.destination_ip), args.receiver])
    delivery = Delivery(args.receiver, os.environ.get("NEXGUARD_AGENT_TOKEN", ""))
    os.umask(0o077)
    cutoff = datetime.now(UTC).replace(microsecond=0)
    with sqlite3.connect(args.state, timeout=90) as db:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS cursor(id INTEGER PRIMARY KEY, binding TEXT, stamp TEXT)")
            db.execute("INSERT OR IGNORE INTO cursor VALUES(1,?,?)", (binding, args.start.isoformat()))
        while True:
            try:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    saved, stamp = db.execute("SELECT binding,stamp FROM cursor WHERE id=1").fetchone()
                    if saved != binding:
                        parser.error("state belongs to a different source or receiver")
                    start = timestamp(stamp)
                    end = min(start + timedelta(minutes=1), cutoff)
                    if end > start:
                        forward(read_native(args.platform, start, end), scope, args.platform,
                                args.destination_ip, start, end, delivery)
                        db.execute("UPDATE cursor SET stamp=? WHERE id=1", (end.isoformat(),))
                        continue
                if args.once:
                    return 0
                time.sleep(5)
                cutoff = datetime.now(UTC).replace(microsecond=0)
            except (OSError, subprocess.SubprocessError, ElementTree.ParseError, ValueError) as error:
                print(f"Sign-in collection paused ({type(error).__name__}); checkpoint retained", file=sys.stderr)
                if args.once:
                    return 1
                time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
