import struct


def build_client_hello(sni: str, ech: bool = False, pad: int = 0) -> bytes:
    """ClientHello sintético. `pad` añade una extensión de relleno ANTES del SNI,
    para forzar que el SNI caiga en un segundo segmento TCP al fragmentar."""
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    exts = b""
    if pad:
        exts += struct.pack("!HH", 0x0015, pad) + b"\x00" * pad
    if ech:
        exts += struct.pack("!HH", 0xFE0D, 4) + b"\x00" * 4
    exts += struct.pack("!HH", 0x000A, 4) + b"\x00\x02\x00\x1d"
    exts += sni_ext
    body = (
        struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00"
        + struct.pack("!H", 4) + b"\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
