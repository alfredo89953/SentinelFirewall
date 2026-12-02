"""Seguimiento de flujos TCP: reensambla el ClientHello y recuerda el dominio de cada conexión.

Resuelve tres problemas del enfoque "un paquete = una decisión":
  1. ClientHello fragmentado en varios segmentos (key shares post-cuánticos).
  2. Conexiones ya abiertas (HTTP/2): el dominio se recuerda y se reevalúa en cada paquete.
  3. Reutilización de 4-tupla (puerto efímero): se detecta el inicio de un nuevo ClientHello.
"""
from __future__ import annotations

import time
from collections import OrderedDict

from .parsers import extract_http_host, is_client_hello_start, parse_client_hello

HTTP_PORT = 80
MAX_HELLO_BYTES = 16384


class Flow:
    __slots__ = ("domain", "buf", "base", "done", "recorded", "ech", "ech_noted", "last_seen")

    def __init__(self, base: int, now: float):
        self.domain: str | None = None
        self.buf = bytearray()
        self.base = base
        self.done = False
        self.recorded = False
        self.ech = False
        self.ech_noted = False
        self.last_seen = now


class FlowTracker:
    def __init__(self, max_flows: int = 50_000, ttl_s: float = 1800):
        self._flows: OrderedDict[tuple, Flow] = OrderedDict()
        self._max = max_flows
        self._ttl = ttl_s

    def __len__(self) -> int:
        return len(self._flows)

    def drop(self, key: tuple) -> None:
        self._flows.pop(key, None)

    def observe(self, key: tuple, seq: int, payload: bytes, dst_port: int,
                now: float | None = None) -> Flow:
        now = time.monotonic() if now is None else now
        flow = self._flows.get(key)
        if flow is not None and now - flow.last_seen > self._ttl:
            flow = None

        if dst_port == HTTP_PORT:
            if flow is None:
                flow = self._new(key, seq, now)
            host = extract_http_host(payload)
            if host and host != flow.domain:
                flow.domain = host
                flow.recorded = False
            flow.done = True
        else:
            starts = is_client_hello_start(payload)
            # Nuevo ClientHello con otro seq => nueva conexión que reutiliza la 4-tupla.
            if flow is None or (starts and seq != flow.base):
                flow = self._new(key, seq, now)
            if not flow.done:
                self._feed_tls(flow, seq, payload)

        flow.last_seen = now
        self._flows.move_to_end(key)
        return flow

    def _new(self, key: tuple, seq: int, now: float) -> Flow:
        flow = Flow(seq, now)
        self._flows[key] = flow
        while len(self._flows) > self._max:
            self._flows.popitem(last=False)
        return flow

    @staticmethod
    def _feed_tls(flow: Flow, seq: int, payload: bytes) -> None:
        offset = (seq - flow.base) & 0xFFFFFFFF
        blen = len(flow.buf)
        if offset >= 0x80000000:
            pass  # segmento anterior al inicio: se ignora
        elif offset > blen:
            flow.done = True  # hueco (paquete fuera de orden): no se puede reensamblar
            flow.buf = bytearray()
            return
        else:
            tail = payload[blen - offset:]  # vacío si es retransmisión pura
            if tail:
                flow.buf += tail

        result = parse_client_hello(bytes(flow.buf))
        flow.ech = flow.ech or result.ech
        if result.status == "found":
            flow.domain = result.sni
            flow.done = True
        elif result.status in ("no_sni", "not_tls") or len(flow.buf) > MAX_HELLO_BYTES:
            flow.done = True
        if flow.done:
            flow.buf = bytearray()
