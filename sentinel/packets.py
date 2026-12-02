"""Construcción de paquetes TCP RST (IPv4/IPv6) con checksums correctos.

Sin dependencias de pydivert: se construyen bytes crudos y el worker los inyecta.
"""
from __future__ import annotations

import socket
import struct

_FLAG_RST_ACK = 0x14


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _tcp_segment(src_port: int, dst_port: int, seq: int, ack: int, csum: int) -> bytes:
    return struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        5 << 4, _FLAG_RST_ACK, 0, csum, 0,
    )


def build_rst(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
              seq: int, ack: int, ipv6: bool = False) -> bytes:
    """Devuelve un paquete IP completo con TCP RST+ACK sin payload."""
    if ipv6:
        src, dst = socket.inet_pton(socket.AF_INET6, src_ip), socket.inet_pton(socket.AF_INET6, dst_ip)
        pseudo = src + dst + struct.pack("!IxxxB", 20, 6)
        tcp = _tcp_segment(src_port, dst_port, seq, ack, 0)
        tcp = _tcp_segment(src_port, dst_port, seq, ack, checksum(pseudo + tcp))
        header = struct.pack("!IHBB", 0x60000000, 20, 6, 64) + src + dst
        return header + tcp

    src, dst = socket.inet_pton(socket.AF_INET, src_ip), socket.inet_pton(socket.AF_INET, dst_ip)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, 20)
    tcp = _tcp_segment(src_port, dst_port, seq, ack, 0)
    tcp = _tcp_segment(src_port, dst_port, seq, ack, checksum(pseudo + tcp))
    header = struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0x4000, 64, 6, 0) + src + dst
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + tcp
