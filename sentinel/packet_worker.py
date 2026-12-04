"""Núcleo de intercepción de red (WinDivert): inspección L7 y corte activo con TCP RST."""
from __future__ import annotations

import logging
import threading
import time

import pydivert

from .config import Settings
from .flows import FlowTracker
from .packets import build_rst
from .parsers import is_ech_public_name
from .threat_engine import ThreatEngine, Verdict

log = logging.getLogger("sentinel.worker")


def send_resets(handle: pydivert.WinDivert, packet: pydivert.Packet) -> None:
    """Corta la conexión: RST hacia el cliente (como si fuera el servidor) y hacia el servidor."""
    tcp = packet.tcp
    payload_len = len(packet.payload)
    ipv6 = packet.ipv6 is not None

    to_client = build_rst(
        packet.dst_addr, packet.src_addr, packet.dst_port, packet.src_port,
        seq=tcp.ack_num, ack=(tcp.seq_num + payload_len) & 0xFFFFFFFF, ipv6=ipv6,
    )
    handle.send(pydivert.Packet(to_client, packet.interface, pydivert.Direction.INBOUND))

    to_server = build_rst(
        packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port,
        seq=tcp.seq_num, ack=tcp.ack_num, ipv6=ipv6,
    )
    handle.send(pydivert.Packet(to_server, packet.interface, pydivert.Direction.OUTBOUND))


class PacketFilterWorker(threading.Thread):
    def __init__(self, engine: ThreatEngine, settings: Settings):
        super().__init__(name="packet-filter", daemon=True)
        self._engine = engine
        self._settings = settings
        self._tracker = FlowTracker(settings.max_flows, settings.flow_ttl_s)
        self._stopping = threading.Event()
        self._handle: pydivert.WinDivert | None = None
        self._recent_blocks: dict[tuple, float] = {}

    def _build_filter(self) -> str:
        parts = ["(tcp and (tcp.DstPort == 80 or tcp.DstPort == 443) and tcp.PayloadLength > 0)"]
        if self._settings.block_quic:
            parts.append("(udp and udp.DstPort == 443)")
        return "outbound and not loopback and (" + " or ".join(parts) + ")"

    def run(self) -> None:
        win_filter = self._build_filter()
        try:
            with pydivert.WinDivert(win_filter) as handle:
                self._handle = handle
                self._engine.set_driver_status("running")
                log.info("WinDivert activo. Filtro: %s", win_filter)
                while not self._stopping.is_set():
                    try:
                        packet = handle.recv()
                    except OSError:
                        break  # handle cerrado por stop()
                    self._process(handle, packet)
        except Exception as exc:  # noqa: BLE001
            if not self._stopping.is_set():
                log.exception("Error crítico en el driver WinDivert")
                self._engine.set_driver_status(f"error: {exc}")
                return
        self._engine.set_driver_status("stopped")

    def _process(self, handle: pydivert.WinDivert, packet: pydivert.Packet) -> None:
        try:
            if packet.udp is not None:
                self._engine.count_quic_drop()
                return  # QUIC descartado: el navegador hace fallback a TLS/TCP

            tcp = packet.tcp
            key = (packet.src_addr, packet.src_port, packet.dst_addr, packet.dst_port)
            flow = self._tracker.observe(key, tcp.seq_num, bytes(packet.payload), packet.dst_port)
            protocol = "HTTP" if packet.dst_port == 80 else "HTTPS"

            verdict = self._engine.evaluate(flow.domain, packet.dst_addr)
            if verdict.blocked:
                self._block(handle, packet, key, flow.domain, protocol, verdict)
                return

            ech_hidden = bool(flow.ech and is_ech_public_name(flow.domain))
            if flow.domain and not flow.recorded:
                flow.recorded = True
                self._engine.record_allowed(flow.domain, protocol, packet.dst_addr,
                                            src_port=packet.src_port, ech=ech_hidden)
            if ech_hidden and not flow.ech_noted:
                flow.ech_noted = True
                self._engine.note_ech(flow.domain)
        except Exception:  # noqa: BLE001
            log.exception("Error procesando paquete (fail-open: se reenvía)")

        try:
            handle.send(packet)
        except Exception:  # noqa: BLE001
            log.debug("No se pudo reenviar el paquete", exc_info=True)

    def _block(self, handle, packet, key, domain, protocol: str, verdict: Verdict) -> None:
        host = domain or packet.dst_addr
        now = time.monotonic()
        dedupe_key = (host, packet.src_port)
        last = self._recent_blocks.get(dedupe_key)
        if last is None or now - last > 5:
            self._recent_blocks[dedupe_key] = now
            self._engine.report_block(host, protocol, packet.dst_addr, verdict.source,
                                      src_port=packet.src_port)
            if len(self._recent_blocks) > 2000:
                cutoff = now - 5
                self._recent_blocks = {k: v for k, v in self._recent_blocks.items() if v > cutoff}
        try:
            send_resets(handle, packet)
            self._engine.count_reset()
        except Exception:  # noqa: BLE001
            log.exception("No se pudieron inyectar los TCP RST (el paquete igualmente se descarta)")
        self._tracker.drop(key)

    def stop(self) -> None:
        self._stopping.set()
        if self._handle is not None:
            try:
                self._handle.close()
            except Exception:  # noqa: BLE001
                pass
