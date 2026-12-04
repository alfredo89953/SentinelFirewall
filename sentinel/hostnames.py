"""Normalización de entradas (URL, host:puerto, IP...) a dominio o IP."""
from __future__ import annotations

import ipaddress
import urllib.parse

from .parsers import HOSTNAME_RE


def normalize_entry(entry: str) -> str | None:
    entry = entry.strip().lower()
    if not entry or entry.startswith("#"):
        return None
    try:
        if "://" in entry:
            host = urllib.parse.urlsplit(entry).hostname or ""
        else:
            host = entry.split("/")[0].split("?")[0].split("@")[-1]
            if host.startswith("["):
                host = host[1:].split("]")[0]
            elif host.count(":") == 1:
                host = host.split(":")[0]
    except ValueError:
        return None
    host = host.strip(".")
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if "." in host and HOSTNAME_RE.match(host):
        return host
    return None
