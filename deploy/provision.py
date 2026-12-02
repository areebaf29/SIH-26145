"""Bootstrap distinct, high-entropy source and human credentials on a fresh host."""

import json
import secrets
import sys
from hashlib import sha256
from pathlib import Path
from uuid import uuid4


def main():
    config, output = map(Path, sys.argv[1:])
    scope = {f"{name}_id": str(uuid4()) for name in ("organization", "site", "source")}
    passwords = {name: secrets.token_urlsafe(32) for name in ("sensor", "viewer", "exporter")}
    with output.open("x") as stream:
        json.dump({**scope, **passwords}, stream)
    records = []
    for name, password in passwords.items():
        record = {**scope, "token_sha256": sha256(password.encode()).hexdigest()}
        if name == "sensor":
            (config / "sources.json").write_text(json.dumps([dict(record, origin="pcap_replay")]))
        else:
            records.append(dict(record, username=name, role=name))
    (config / "accounts.json").write_text(json.dumps(records))


if __name__ == "__main__":
    main()
