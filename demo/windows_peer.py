"""Record one benign Windows TCP connection to a disposable local Linux guest."""
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from nexguard.sensor.frames import read_flow, read_pcap


def main():
    qemu = Path(os.environ["ProgramFiles"]) / "qemu/qemu-system-x86_64.exe"
    with subprocess.Popen([str(qemu), "-accel", "tcg", "-m", "384", "-snapshot",
                           "-drive", "file=linux.img,format=qcow2,if=virtio",
                           "-netdev", "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22",
                           "-device", "virtio-net-pci,netdev=n0",
                           "-object", "filter-dump,id=f0,netdev=n0,file=guest.pcap",
                           "-display", "none", "-serial", "file:guest.log"]) as guest:
        try:
            deadline = time.monotonic() + 360
            while time.monotonic() < deadline:
                if guest.poll() is not None:
                    raise RuntimeError("Guest exited")
                serial = Path("guest.log")
                if serial.exists() and b"login:" in serial.read_bytes():
                    break
                time.sleep(2)
            else:
                raise RuntimeError("Linux guest failed to boot")
            with socket.create_connection(("127.0.0.1", 2222), timeout=15) as client:
                banner = client.recv(255)
                assert banner.startswith(b"SSH-"), "Expected the guest service greeting"
            time.sleep(2)
        finally:
            guest.terminate()
            guest.wait(timeout=30)
    records = []
    with Path("guest.pcap").open("rb") as stream:
        for frame in read_pcap(stream):
            parsed = read_flow(frame)
            if parsed is None:
                continue
            key, size = parsed
            if key.ip_protocol == 6 and 22 in (key.source_port, key.destination_port):
                records.append(dict(observed_at=frame.observed_at.isoformat(), source_ip=str(key.source_ip),
                                    destination_ip=str(key.destination_ip), source_port=key.source_port,
                                    destination_port=key.destination_port, byte_count=size))
    assert any(r["destination_port"] == 22 for r in records) and any(r["source_port"] == 22 for r in records)
    Path("peer-metadata.json").write_text(json.dumps(records, indent=2))
    print("Recorded", len(records), "TCP packet headers in both directions")


if __name__ == "__main__":
    main()
