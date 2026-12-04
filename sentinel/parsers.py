"""Parsers ligeros de capa 7: TLS ClientHello (SNI / ECH) y cabecera HTTP Host.

Sin dependencias de Windows: se pueden probar en cualquier plataforma.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Solo caracteres válidos en un hostname. Protege el panel web contra SNI maliciosos.
HOSTNAME_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$")

_HTTP_METHODS = (
    b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ",
)

_TLS_HANDSHAKE = 0x16
_HS_CLIENT_HELLO = 0x01
_EXT_SNI = 0x0000
_EXT_ECH = 0xFE0D


# Chrome/Edge envían la extensión ECH "GREASE" (falsa) en casi todas las conexiones, así que
# su sola presencia NO implica que el destino esté oculto. Solo cuando el SNI visible es el
# "public_name" de un proveedor de ECH sabemos que el destino real va cifrado.
ECH_PUBLIC_NAMES = ("cloudflare-ech.com",)


def is_ech_public_name(host: str | None) -> bool:
    return bool(host) and any(host == n or host.endswith("." + n) for n in ECH_PUBLIC_NAMES)


@dataclass(frozen=True)
class ClientHelloResult:
    # found | no_sni | incomplete | not_tls
    status: str
    sni: str | None = None
    ech: bool = False


def is_client_hello_start(payload: bytes) -> bool:
    """True si el payload empieza como un registro TLS con handshake ClientHello."""
    return (
        len(payload) >= 6
        and payload[0] == _TLS_HANDSHAKE
        and payload[1] == 0x03
        and payload[5] == _HS_CLIENT_HELLO
    )


def parse_client_hello(buf: bytes) -> ClientHelloResult:
    """Parser incremental: se puede llamar con un ClientHello parcial (reensamblado)."""
    n = len(buf)
    if n >= 1 and buf[0] != _TLS_HANDSHAKE:
        return ClientHelloResult("not_tls")
    if n < 6:
        return ClientHelloResult("incomplete")
    if buf[5] != _HS_CLIENT_HELLO:
        return ClientHelloResult("not_tls")

    pos = 9 + 2 + 32  # cabecera handshake + versión + random
    if pos + 1 > n:
        return ClientHelloResult("incomplete")
    pos += 1 + buf[pos]  # session id

    if pos + 2 > n:
        return ClientHelloResult("incomplete")
    pos += 2 + int.from_bytes(buf[pos:pos + 2], "big")  # cipher suites

    if pos + 1 > n:
        return ClientHelloResult("incomplete")
    pos += 1 + buf[pos]  # compression methods

    if pos + 2 > n:
        return ClientHelloResult("incomplete")
    ext_end = pos + 2 + int.from_bytes(buf[pos:pos + 2], "big")
    pos += 2

    sni: str | None = None
    ech = False
    while pos + 4 <= ext_end:
        if pos + 4 > n:
            break
        ext_type = int.from_bytes(buf[pos:pos + 2], "big")
        ext_len = int.from_bytes(buf[pos + 2:pos + 4], "big")
        pos += 4
        if pos + ext_len > n:
            break  # extensión truncada: falta el siguiente segmento
        if ext_type == _EXT_SNI and ext_len >= 5:
            name_len = int.from_bytes(buf[pos + 3:pos + 5], "big")
            if name_len and 5 + name_len <= ext_len:
                candidate = buf[pos + 5:pos + 5 + name_len].decode("ascii", "ignore").lower().strip(".")
                if HOSTNAME_RE.match(candidate):
                    sni = candidate
        elif ext_type == _EXT_ECH:
            ech = True
        pos += ext_len

    if sni:
        return ClientHelloResult("found", sni, ech)
    if ext_end > n:
        return ClientHelloResult("incomplete", None, ech)
    return ClientHelloResult("no_sni", None, ech)


def extract_http_host(payload: bytes) -> str | None:
    """Devuelve el host de una petición HTTP/1.x o None."""
    if not payload.startswith(_HTTP_METHODS):
        return None
    head = payload[:4096].split(b"\r\n\r\n", 1)[0].decode("latin-1")
    for line in head.split("\r\n")[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "host":
            host = value.strip().lower()
            if host.startswith("["):
                host = host[1:].split("]")[0]
            else:
                host = host.split(":")[0]
            host = host.strip(".")
            return host if HOSTNAME_RE.match(host) else None
    return None
