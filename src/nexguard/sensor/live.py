"""Linux packet socket capture bound to one authorized receive interface."""

import socket
from contextlib import contextmanager
from datetime import UTC, datetime
from struct import unpack

from nexguard.sensor.frames import SNAPSHOT_BYTES, Frame

_ETH_P_ALL = 3
_SOL_PACKET = 263
_PACKET_STATISTICS = 6
_PACKET_IGNORE_OUTGOING = 23


class LinuxCapture:
    def __init__(self, packet_socket: socket.socket):
        self._socket = packet_socket
        self._buffer = bytearray(SNAPSHOT_BYTES)

    @classmethod
    @contextmanager
    def open(cls, interface: str):
        if not hasattr(socket, "AF_PACKET"):
            raise OSError("live capture requires Linux AF_PACKET")
        # Protocol zero leaves the socket unsubscribed until it is bound.
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as packet_socket:
            packet_socket.setsockopt(_SOL_PACKET, _PACKET_IGNORE_OUTGOING, 1)
            packet_socket.bind((interface, _ETH_P_ALL))
            packet_socket.settimeout(0.25)
            yield cls(packet_socket)

    def receive(self) -> Frame | None:
        try:
            length, _, _, _ = self._socket.recvmsg_into(
                [self._buffer], 0, socket.MSG_TRUNC,
            )
        except TimeoutError:
            return None
        snapshot = bytes(self._buffer[:min(length, SNAPSHOT_BYTES)])
        return Frame(datetime.now(UTC), snapshot, length)

    def read_counters(self) -> tuple[int, int]:
        # The kernel resets these socket-local counters on each read.
        return unpack("=II", self._socket.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8))
