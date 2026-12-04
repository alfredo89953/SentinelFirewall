"""Atribución de conexiones a procesos (puerto local -> PID -> nombre) usando psutil.

WinDivert en capa de red no conoce el PID, así que un hilo refresca la tabla de sockets
cada segundo y guarda una retención corta para cubrir conexiones efímeras.
psutil es opcional: sin él, la columna "Proceso" queda vacía.
"""
from __future__ import annotations

import logging
import threading
import time

try:
    import psutil
except ImportError:  # opcional
    psutil = None

log = logging.getLogger("sentinel.procinfo")


class ProcessResolver(threading.Thread):
    def __init__(self, interval: float = 1.0, retention: float = 120.0, on_refresh=None):
        super().__init__(name="proc-resolver", daemon=True)
        self.available = psutil is not None
        self._interval = interval
        self._retention = retention
        self._on_refresh = on_refresh
        self._lock = threading.Lock()
        self._ports: dict[int, tuple[float, int]] = {}
        self._names: dict[int, tuple[float, str]] = {}
        self._stop_evt = threading.Event()

    def lookup(self, port: int) -> dict | None:
        with self._lock:
            item = self._ports.get(port)
            if not item:
                return None
            pid = item[1]
            name = self._names.get(pid, (0, ""))[1] or f"PID {pid}"
        return {"pid": pid, "name": name}

    def _name_of(self, pid: int) -> str:
        try:
            return psutil.Process(pid).name()
        except Exception:  # noqa: BLE001 (AccessDenied, NoSuchProcess...)
            return f"PID {pid}"

    def _poll(self) -> None:
        now = time.time()
        try:
            connections = psutil.net_connections(kind="tcp")
        except Exception:  # noqa: BLE001
            log.debug("net_connections falló", exc_info=True)
            return
        fresh: dict[int, int] = {}
        for conn in connections:
            if conn.pid and conn.laddr and conn.status != psutil.CONN_LISTEN:
                fresh[conn.laddr.port] = conn.pid

        names_to_resolve = []
        with self._lock:
            for port, pid in fresh.items():
                self._ports[port] = (now, pid)
            cutoff = now - self._retention
            self._ports = {p: v for p, v in self._ports.items() if v[0] >= cutoff}
            for pid in set(fresh.values()):
                cached = self._names.get(pid)
                if cached is None or now - cached[0] > 300:
                    names_to_resolve.append(pid)
        resolved = {pid: (now, self._name_of(pid)) for pid in names_to_resolve}
        if resolved:
            with self._lock:
                self._names.update(resolved)
                if len(self._names) > 5000:
                    self._names = dict(list(self._names.items())[-2000:])

    def run(self) -> None:
        if not self.available:
            log.info("psutil no instalado: la atribución de procesos está desactivada")
            return
        while not self._stop_evt.is_set():
            self._poll()
            if self._on_refresh:
                try:
                    self._on_refresh()
                except Exception:  # noqa: BLE001
                    log.exception("Fallo en on_refresh")
            self._stop_evt.wait(self._interval)

    def stop(self) -> None:
        self._stop_evt.set()
