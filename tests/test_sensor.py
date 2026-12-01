import json
import struct
import subprocess
import sys
from datetime import UTC, datetime
from io import BytesIO
from ipaddress import ip_address

import pytest

from nexguard.events import telemetry_event_adapter
from nexguard.sensor.frames import CaptureFormatError, Frame, read_flow, read_pcap

_SCOPE = [
    "--organization-id", "10000000-0000-4000-8000-000000000001",
    "--site-id", "10000000-0000-4000-8000-000000000002",
    "--source-id", "10000000-0000-4000-8000-000000000003",
]
_STAMP = datetime(2026, 1, 1, tzinfo=UTC)
_MACS = bytes(12)


def ipv4_frame(source_port=12345, fragments=0, payload=b"synthetic"):
    udp = struct.pack("!HHHH", source_port, 53, 8 + len(payload), 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload), 0,
        fragments, 64, 17, 0, ip_address("192.0.2.1").packed,
        ip_address("192.0.2.2").packed,
    )
    return _MACS + b"\x08\x00" + ip + udp + payload


def pcap(records, endian="<", nanoseconds=False, link=1):
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    header = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
    return header + b"".join(
        struct.pack(endian + "IIII", seconds, fraction, len(data), len(data)) + data
        for seconds, fraction, data in records
    )


def replay(path, *options):
    return subprocess.run(
        [sys.executable, "-m", "nexguard.sensor.cli", "replay", str(path), *_SCOPE, *options],
        capture_output=True, text=True, timeout=10,
    )


def test_replay_aggregates_metadata_and_repeats_event_ids(tmp_path):
    path = tmp_path / "fixture.pcap"
    packet = ipv4_frame()
    path.write_bytes(pcap([
        (100, 200, packet), (101, 300, packet), (102, 0, _MACS + b"\x08\x06"),
        (105, 0, packet),
    ]))

    result = replay(path)
    assert result.returncode == 0, result.stderr
    events = [telemetry_event_adapter.validate_json(line) for line in result.stdout.splitlines()]
    first, second = events
    assert first.origin == "pcap_replay"
    assert first.observed_at == datetime.fromtimestamp(100, UTC).replace(microsecond=200)
    assert first.data.packet_count == 2
    assert first.data.byte_count == 2 * (len(packet) - 14)
    assert first.data.destination_port == 53
    assert second.data.packet_count == 1
    assert "synthetic" not in result.stdout
    health = json.loads(result.stderr)
    assert (health["frames_received"], health["frames_skipped"], health["events_emitted"]) == (4, 1, 2)
    assert "socket_drops" not in health

    renamed = path.rename(tmp_path / "renamed.pcap")
    assert replay(renamed).stdout == result.stdout


def test_flow_limit_flushes_without_losing_packets(tmp_path):
    path = tmp_path / "fixture.pcap"
    path.write_bytes(pcap([
        (100, 0, ipv4_frame(1000)),
        (100, 1, ipv4_frame(1001)),
        (100, 2, ipv4_frame(1000)),
    ]))
    result = replay(path, "--max-flows", "1")
    assert result.returncode == 0, result.stderr
    events = [telemetry_event_adapter.validate_json(line) for line in result.stdout.splitlines()]
    assert len({event.event_id for event in events}) == 3
    assert sum(event.data.packet_count for event in events) == 3
    assert json.loads(result.stderr)["capacity_flushes"] == 2


def test_replay_rejects_truncated_record(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(pcap([(100, 0, ipv4_frame())])[:-1])
    result = replay(path)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "incomplete PCAP record data" in json.loads(result.stderr)["message"]


def test_rejects_unsupported_link_type():
    with pytest.raises(CaptureFormatError, match="Ethernet"):
        list(read_pcap(BytesIO(pcap([], link=101))))


def test_big_endian_nanosecond_timestamp():
    data = pcap([(100, 123456789, ipv4_frame())], endian=">", nanoseconds=True)
    frame, = read_pcap(BytesIO(data))
    assert frame.observed_at.microsecond == 123456


@pytest.mark.parametrize("flag", [0x2000, 1])
def test_ipv4_fragments_have_no_ports(flag):
    packet = ipv4_frame(fragments=flag)
    key, _ = read_flow(Frame(_STAMP, packet, len(packet)))
    assert key.ip_protocol == 17
    assert key.source_port is None
    assert key.destination_port is None


def test_ipv6_transport_through_destination_options_and_vlan():
    udp = struct.pack("!HHHH", 45000, 443, 8, 0)
    extension = bytes([17, 0]) + bytes(6)
    ip = struct.pack(
        "!IHBB16s16s", 6 << 28, len(extension) + len(udp), 60, 64,
        ip_address("2001:db8::1").packed, ip_address("2001:db8::2").packed,
    )
    packet = _MACS + b"\x81\x00\x00\x01\x86\xdd" + ip + extension + udp
    key, length = read_flow(Frame(_STAMP, packet, len(packet)))
    assert str(key.source_ip) == "2001:db8::1"
    assert key.ip_protocol == 17
    assert (key.source_port, key.destination_port) == (45000, 443)
    assert length == 56


def test_short_snapshots_can_emit_ip_without_transport():
    packet = ipv4_frame()
    key, length = read_flow(Frame(_STAMP, packet[:34], len(packet)))
    assert key.source_port is None
    assert length == len(packet) - 14
    assert read_flow(Frame(_STAMP, packet[:30], len(packet))) is None


def test_rejects_ip_length_larger_than_wire_size():
    packet = ipv4_frame()
    assert read_flow(Frame(_STAMP, packet[:-1], len(packet) - 1)) is None
