"""Parseo de feeds de amenazas (texto plano y CSV de URLhaus)."""
from __future__ import annotations

import csv

from .hostnames import normalize_entry


def parse_urlhaus_csv(text: str, only_online: bool = True) -> set[str]:
    """Extrae hosts de un CSV de URLhaus. Detecta columnas por cabecera; si no hay, usa
    el orden documentado: id, dateadded, url, url_status, ..."""
    lines = text.splitlines()
    header: list[str] | None = None
    for line in lines:
        if line.startswith("#"):
            candidate = [c.strip().strip('"').lower() for c in line.lstrip("# ").split(",")]
            if "url" in candidate:
                header = candidate

    hosts: set[str] = set()
    url_idx, status_idx = 2, 3
    pending_header = header is None
    if header:
        url_idx = header.index("url")
        status_idx = header.index("url_status") if "url_status" in header else -1

    for row in csv.reader(l for l in lines if l and not l.startswith("#")):
        if pending_header:
            pending_header = False
            lowered = [c.strip().lower() for c in row]
            if "url" in lowered:  # primera fila sin '#': es la cabecera
                url_idx = lowered.index("url")
                status_idx = lowered.index("url_status") if "url_status" in lowered else -1
                continue
        if len(row) <= url_idx:
            continue
        if only_online and 0 <= status_idx < len(row) and row[status_idx].strip().lower() != "online":
            continue
        host = normalize_entry(row[url_idx])
        if host:
            hosts.add(host)
    return hosts


def parse_feed(text: str, fmt: str = "text") -> set[str]:
    if fmt == "urlhaus_csv":
        return parse_urlhaus_csv(text)
    hosts = set()
    for line in text.splitlines():
        host = normalize_entry(line)
        if host:
            hosts.add(host)
    return hosts
