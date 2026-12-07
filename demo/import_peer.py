"""Import an authorized CI peer trace through the receiver and create a scoped replay manifest."""

import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from uuid import UUID, uuid5

from nexguard.delivery import Delivery, receiver_url
from nexguard.events import NetworkFlowEvent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--receiver", required=True, type=receiver_url)
    for name in ("organization", "site", "source"):
        parser.add_argument(f"--{name}-id", required=True, type=UUID)
    args = parser.parse_args()
    rows = json.loads(args.fixture.read_bytes())
    scope = {
        k: str(getattr(args, k)) for k in ("organization_id", "site_id", "source_id")
    }
    fingerprint = hashlib.sha256(args.fixture.read_bytes()).hexdigest()
    delivery = Delivery(args.receiver, os.environ["NEXGUARD_PASSIVE_TOKEN"])
    windows_ip = next(r["source_ip"] for r in rows if r["destination_port"] == 80)
    linux_ip = next(r["destination_ip"] for r in rows if r["destination_port"] == 80)
    ids = []
    for index, row in enumerate(rows):
        eid = uuid5(args.source_id, f"peer-demo:{fingerprint}:{index}")
        event = NetworkFlowEvent(
            schema_version="1",
            event_id=eid,
            event_type="network_flow",
            origin="pcap_replay",
            observed_at=row["observed_at"],
            **scope,
            data={
                **{k: v for k, v in row.items() if k != "observed_at"},
                "ip_protocol": 6,
                "packet_count": 1,
            },
        )
        if delivery.post([event.model_dump_json()]) not in (200, 204):
            raise RuntimeError("Receiver failed to acknowledge packet metadata")
        ids.append(str(eid))
        time.sleep(0.35)
    args.manifest.write_text(
        json.dumps(
            {
                "scope": scope,
                "windows_ip": windows_ip,
                "event_ids": ids,
                "hosts": {windows_ip: "Windows Server · NAT", linux_ip: "Linux guest"},
                "capture_sha256": fingerprint,
            }
        )
    )


if __name__ == "__main__":
    main()
