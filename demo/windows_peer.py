"""Record one benign Windows TCP connection to a disposable local Linux guest."""
import json
import shutil
import socket
import subprocess
import time
from pathlib import Path
from nexguard.sensor.frames import read_flow, read_pcap


def main():
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise RuntimeError("QEMU missing from PATH")
    with Path("guest.log").open("wb") as log, subprocess.Popen([str(qemu), "-accel", "tcg", "-cpu", "max", "-m", "768",
                           "-kernel",str(Path("lab-kernel").resolve()),"-initrd",str(Path("lab-init.gz").resolve()),"-append","console=ttyS0 net.ifnames=0 rdinit=/init",
                           "-netdev", "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:2280-:80",
                           "-device", "e1000,netdev=n0",
                           "-object", "filter-dump,id=f0,netdev=n0,file=guest.pcap",
                           "-display", "none", "-serial", "stdio","-monitor","tcp:127.0.0.1:4444,server,nowait"], stdin=subprocess.DEVNULL, stdout=log, stderr=log) as guest:
        try:
            deadline = time.monotonic() + 360
            while time.monotonic() < deadline:
                if guest.poll() is not None:
                    raise RuntimeError("Guest exited: " + Path("guest.log").read_text(errors="replace")[-2000:])
                serial = Path("guest.log")
                if serial.exists() and b"NX_HTTP_READY" in serial.read_bytes():
                    break
                time.sleep(2)
            else:
                raise RuntimeError("Linux guest readiness timeout: " + serial.read_text(errors="replace")[-2500:])
            with socket.create_connection(("127.0.0.1", 2280), timeout=15) as client:
                client.sendall(b"GET / HTTP/1.0\r\nHost: lab\r\n\r\n")
                response = client.makefile("rb").read()
                assert b"NexGuard Linux lab response" in response
            time.sleep(2)
        finally:
            if guest.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1",4444),timeout=3) as monitor:
                        monitor.sendall(b"quit\n")
                    guest.wait(timeout=8)
                except (OSError, subprocess.TimeoutExpired):
                    guest.terminate()
                    guest.wait(timeout=15)
    records = []
    with Path("guest.pcap").open("rb") as stream:
        for frame in read_pcap(stream):
            parsed = read_flow(frame)
            if parsed is None:
                continue
            key, size = parsed
            if key.ip_protocol == 6 and 80 in (key.source_port, key.destination_port):
                records.append(dict(observed_at=frame.observed_at.isoformat(), source_ip=str(key.source_ip),
                                    destination_ip=str(key.destination_ip), source_port=key.source_port,
                                    destination_port=key.destination_port, byte_count=size))
    assert any(r["destination_port"] == 80 for r in records) and any(r["source_port"] == 80 for r in records)
    Path("peer-metadata.json").write_text(json.dumps(records, indent=2))
    print("Recorded", len(records), "TCP packet headers in both directions")


if __name__ == "__main__":
    main()
