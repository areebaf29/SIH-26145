"""Read bounded Ethernet snapshots and extract IP metadata."""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from struct import unpack, unpack_from
from typing import BinaryIO

SNAPSHOT_BYTES = 256
_MAX_RECORD_BYTES = 256 * 1024
_PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureFormatError(ValueError):
    """A capture is unsupported or contains an invalid record."""


@dataclass(frozen=True)
class Frame:
    observed_at: datetime
    snapshot: bytes
    wire_size: int


@dataclass(frozen=True)
class FlowKey:
    source_ip: IPv4Address | IPv6Address
    destination_ip: IPv4Address | IPv6Address
    ip_protocol: int
    source_port: int | None
    destination_port: int | None


def read_pcap(source: BinaryIO) -> Iterator[Frame]:
    header = source.read(24)
    if len(header) != 24 or header[:4] not in _PCAP_FORMATS:
        raise CaptureFormatError("expected a classic PCAP file")
    endian, resolution = _PCAP_FORMATS[header[:4]]
    major, minor, _, _, snaplen, link = unpack(endian + "HHIIII", header[4:])
    if (major, minor) != (2, 4) or link & 0xFFFF != 1 or snaplen < 1:
        raise CaptureFormatError("expected PCAP 2.4 with Ethernet link type")

    while record := source.read(16):
        if len(record) != 16:
            raise CaptureFormatError("incomplete PCAP record header")
        seconds, fraction, captured, original = unpack(endian + "IIII", record)
        if fraction >= resolution or captured > min(snaplen, original, _MAX_RECORD_BYTES):
            raise CaptureFormatError("invalid PCAP record timestamp or length")
        data = source.read(captured)
        if len(data) != captured:
            raise CaptureFormatError("incomplete PCAP record data")
        observed = datetime.fromtimestamp(seconds, UTC).replace(
            microsecond=fraction * 1_000_000 // resolution,
        )
        yield Frame(observed, data[:SNAPSHOT_BYTES], original)


def _ports(data: bytes, offset: int, end: int, protocol: int) -> tuple[int | None, int | None]:
    if protocol in (6, 17) and offset + 4 <= min(len(data), end):
        return unpack_from("!HH", data, offset)
    return None, None


def _ipv4(data: bytes, start: int, wire_size: int) -> tuple[FlowKey, int] | None:
    if len(data) < start + 20 or data[start] >> 4 != 4:
        return None
    header_size = (data[start] & 0x0F) * 4
    length = unpack_from("!H", data, start + 2)[0]
    if header_size < 20 or header_size > length or start + length > wire_size:
        return None
    fragment = unpack_from("!H", data, start + 6)[0]
    protocol = data[start + 9]
    ports = (None, None) if fragment & 0x3FFF else _ports(
        data, start + header_size, start + length, protocol,
    )
    return FlowKey(
        IPv4Address(data[start + 12:start + 16]),
        IPv4Address(data[start + 16:start + 20]),
        protocol,
        *ports,
    ), length


def _ipv6(data: bytes, start: int, wire_size: int) -> tuple[FlowKey, int] | None:
    if len(data) < start + 40 or data[start] >> 4 != 6:
        return None
    length = 40 + unpack_from("!H", data, start + 4)[0]
    end = start + length
    if end > wire_size:
        return None
    protocol = data[start + 6]
    offset = start + 40
    ports = (None, None)
    for _ in range(8):
        if protocol not in (0, 43, 44, 51, 60):
            ports = _ports(data, offset, end, protocol)
            break
        if offset + 2 > min(len(data), end):
            return None
        next_protocol, size = data[offset:offset + 2]
        if protocol == 44:
            if offset + 8 > min(len(data), end):
                return None
            protocol = next_protocol
            break
        offset += (size + 2) * 4 if protocol == 51 else (size + 1) * 8
        if offset > min(len(data), end):
            return None
        protocol = next_protocol
    else:
        return None

    return FlowKey(
        IPv6Address(data[start + 8:start + 24]),
        IPv6Address(data[start + 24:start + 40]),
        protocol,
        *ports,
    ), length


def read_flow(frame: Frame) -> tuple[FlowKey, int] | None:
    data = frame.snapshot
    if len(data) < 14:
        return None
    offset = 14
    ethertype = unpack_from("!H", data, 12)[0]
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        if len(data) < offset + 4:
            return None
        ethertype = unpack_from("!H", data, offset + 2)[0]
        offset += 4
    if ethertype == 0x0800:
        return _ipv4(data, offset, frame.wire_size)
    if ethertype == 0x86DD:
        return _ipv6(data, offset, frame.wire_size)
    return None
