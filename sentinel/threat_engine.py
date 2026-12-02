"""Motor de inteligencia de amenazas: listas, feeds, veredictos y telemetría.

Prioridad de evaluación:
    1. Lista blanca (custom_whitelist.txt)   -> permite siempre
    2. Lista negra manual (custom_blacklist.txt)
    3. Feeds públicos (OpenPhish, URLhaus, ...)
Sin dependencias de Windows: la notificación se inyecta (Notifier).
"""
from __future__ import annotations

import datetime
import ipaddress
import logging
import os
import queue
import re
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, deque
from dataclasses import dataclass

from .config import APP_VERSION, Paths, Settings
from .parsers import HOSTNAME_RE

log = logging.getLogger("sentinel.engine")


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    source: str = "none"  # whitelist | custom | feed | none


ALLOW_NONE = Verdict(False, "none")
ALLOW_WHITELIST = Verdict(False, "whitelist")
BLOCK_CUSTOM = Verdict(True, "custom")
BLOCK_FEED = Verdict(True, "feed")


def normalize_entry(entry: str) -> str | None:
    """Normaliza una línea de feed/lista (URL, host:puerto, IP...) a dominio o IP."""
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


def _safe_name(name: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", name.lower()) or "feed"


class ThreatEngine:
    def __init__(self, paths: Paths, settings: Settings, audit=None, notifier=None):
        self._paths = paths
        self._settings = settings
        self._audit = audit
        self._notifier = notifier
        self._lock = threading.RLock()
        self._update_lock = threading.Lock()
        self._stop = threading.Event()

        self._feed_sets: dict[str, set[str]] = {}
        self._feed_hosts: set[str] = set()
        self._feed_status: dict[str, dict] = {
            f["name"]: {"name": f["name"], "ok": None, "count": 0, "updated": "—", "error": ""}
            for f in settings.feeds
        }
        self.whitelist: set[str] = self._read_list(paths.whitelist_file)
        self.blacklist: set[str] = self._read_list(paths.blacklist_file)

        self.blocked_count = 0
        self.inspected_count = 0
        self.resets_sent = 0
        self.quic_dropped = 0
        self.ech_seen = 0
        self.last_update = "Nunca"
        self._events: deque = deque(maxlen=settings.max_recent_events)
        self._event_id = 0
        self._timeline: dict[int, list[int]] = {}
        self._top_blocked: Counter = Counter()
        self._ech_logged: dict[str, float] = {}
        self._started = time.time()
        self._driver_status = "starting"

        self._sink: queue.Queue = queue.Queue(maxsize=5000)
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ ciclo de vida
    def start(self) -> None:
        for name, target in (("event-sink", self._sink_loop), ("feed-scheduler", self._scheduler_loop)):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sink.put_nowait(None)
        except queue.Full:
            pass

    def set_driver_status(self, status: str) -> None:
        with self._lock:
            self._driver_status = status

    # ------------------------------------------------------------------ listas
    def _read_list(self, path: str) -> set[str]:
        if not os.path.exists(path):
            return set()
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return {h for h in (normalize_entry(line) for line in fh) if h}
        except OSError:
            log.exception("No se pudo leer %s", path)
            return set()

    @staticmethod
    def _write_atomic(path: str, lines) -> None:
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
            os.replace(tmp, path)
        except OSError:
            log.exception("No se pudo escribir %s", path)

    def _persist(self, list_type: str) -> None:
        if list_type == "whitelist":
            self._write_atomic(self._paths.whitelist_file, sorted(self.whitelist))
        else:
            self._write_atomic(self._paths.blacklist_file, sorted(self.blacklist))

    def update_rule(self, list_type: str, action: str, raw: str) -> tuple[bool, str]:
        if list_type not in ("whitelist", "blacklist") or action not in ("add", "remove"):
            return False, "Parámetros inválidos"
        host = normalize_entry(raw or "")
        if not host:
            return False, "Dominio o IP inválido"
        other_type = "blacklist" if list_type == "whitelist" else "whitelist"
        with self._lock:
            target = getattr(self, list_type)
            other = getattr(self, other_type)
            if action == "add":
                target.add(host)
                if host in other:  # una entrada nunca vive en ambas listas
                    other.discard(host)
                    self._persist(other_type)
            else:
                target.discard(host)
            self._persist(list_type)
        if self._audit:
            self._audit.write("rule_change", list=list_type, action=action, host=host)
        log.info("Regla %s %s: %s", list_type, action, host)
        return True, host

    # ------------------------------------------------------------------ feeds
    def load_cache(self) -> None:
        loaded = False
        for feed in self._settings.feeds:
            name = feed["name"]
            path = os.path.join(self._paths.cache_dir, _safe_name(name) + ".txt")
            if not os.path.exists(path):
                continue
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    hosts = {line.strip() for line in fh if line.strip()}
            except OSError:
                log.exception("Caché ilegible: %s", path)
                continue
            with self._lock:
                self._feed_sets[name] = hosts
                self._feed_status[name].update(ok=True, count=len(hosts), updated="Caché local")
            loaded = True
        if loaded:
            with self._lock:
                self._rebuild_feed_hosts()
                self.last_update = "Caché local"

    def _rebuild_feed_hosts(self) -> None:
        merged: set[str] = set()
        for hosts in self._feed_sets.values():
            merged |= hosts
        self._feed_hosts = merged

    def _download_feed(self, url: str) -> set[str]:
        if not url.lower().startswith("https://"):
            raise ValueError("solo se permiten feeds HTTPS")
        limit = self._settings.feed_max_bytes
        req = urllib.request.Request(url, headers={"User-Agent": f"SentinelFW/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=self._settings.feed_timeout_s) as resp:
            raw = resp.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("feed demasiado grande")
        hosts = set()
        for line in raw.decode("utf-8", "ignore").splitlines():
            host = normalize_entry(line)
            if host:
                hosts.add(host)
        return hosts

    def update_feeds(self, notify: bool = False) -> dict:
        if not self._update_lock.acquire(blocking=False):
            return {"ok": False, "busy": True}
        try:
            updated = 0
            for feed in self._settings.feeds:
                name, url = feed["name"], feed["url"]
                try:
                    hosts = self._download_feed(url)
                    if not hosts:
                        raise ValueError("feed vacío")
                except Exception as exc:  # noqa: BLE001
                    log.warning("Feed %s falló: %s", name, exc)
                    with self._lock:
                        self._feed_status[name].update(ok=False, error=str(exc))
                    continue
                with self._lock:
                    self._feed_sets[name] = hosts
                    self._rebuild_feed_hosts()
                    self._feed_status[name].update(
                        ok=True, count=len(hosts), error="",
                        updated=datetime.datetime.now().strftime("%H:%M:%S"),
                    )
                self._write_atomic(
                    os.path.join(self._paths.cache_dir, _safe_name(name) + ".txt"), sorted(hosts)
                )
                updated += 1
            if updated:
                self.last_update = datetime.datetime.now().strftime("%H:%M:%S")
            total = self.total_signatures()
            log.info("Feeds actualizados: %d/%d, firmas: %d", updated, len(self._settings.feeds), total)
            if self._audit:
                self._audit.write("feeds_updated", feeds_ok=updated, signatures=total)
            if notify and self._notifier:
                self._notifier.notify_info("Listas actualizadas", f"Base de firmas: {total:,} entradas.")
            return {"ok": updated > 0, "feeds_updated": updated, "signatures": total}
        finally:
            self._update_lock.release()

    def update_feeds_async(self, notify: bool = False) -> None:
        threading.Thread(target=self.update_feeds, args=(notify,), name="feed-update", daemon=True).start()

    def total_signatures(self) -> int:
        with self._lock:
            return len(self._feed_hosts) + len(self.blacklist)

    def _scheduler_loop(self) -> None:
        interval = max(0.25, float(self._settings.feed_refresh_hours)) * 3600
        self.update_feeds()
        while not self._stop.wait(interval):
            self.update_feeds()

    # ------------------------------------------------------------------ veredictos
    @staticmethod
    def _suffix_match(host: str, entries: set[str]) -> bool:
        """Coincide con el host o cualquiera de sus dominios padre (mínimo 2 etiquetas)."""
        labels = host.split(".")
        for i in range(max(len(labels) - 1, 1)):
            if ".".join(labels[i:]) in entries:
                return True
        return False

    def evaluate(self, domain: str | None, ip: str | None = None) -> Verdict:
        with self._lock:
            if domain:
                if self._suffix_match(domain, self.whitelist):
                    return ALLOW_WHITELIST
            elif ip and ip in self.whitelist:
                return ALLOW_WHITELIST
            if domain and self._suffix_match(domain, self.blacklist):
                return BLOCK_CUSTOM
            if ip and ip in self.blacklist:
                return BLOCK_CUSTOM
            if domain and self._suffix_match(domain, self._feed_hosts):
                return BLOCK_FEED
            if ip and ip in self._feed_hosts:
                return BLOCK_FEED
        return ALLOW_NONE

    # ------------------------------------------------------------------ telemetría
    def _record(self, host: str, protocol: str, ip: str, blocked: bool, source: str) -> None:
        now = time.time()
        with self._lock:
            self.inspected_count += 1
            minute = int(now // 60)
            bucket = self._timeline.setdefault(minute, [0, 0])
            bucket[0] += 1
            if blocked:
                self.blocked_count += 1
                bucket[1] += 1
                self._top_blocked[host] += 1
                if len(self._top_blocked) > 2000:
                    self._top_blocked = Counter(dict(self._top_blocked.most_common(500)))
            self._event_id += 1
            self._events.appendleft({
                "id": self._event_id,
                "time": time.strftime("%H:%M:%S", time.localtime(now)),
                "action": "BLOQUEADO" if blocked else "PERMITIDO",
                "protocol": protocol,
                "domain": host,
                "dst_ip": ip,
                "reason": source if blocked else "",
            })
            if len(self._timeline) > 90:
                for key in [k for k in self._timeline if k < minute - 60]:
                    del self._timeline[key]

    def record_allowed(self, host: str, protocol: str, ip: str) -> None:
        self._record(host, protocol, ip, False, "")

    def report_block(self, host: str, protocol: str, ip: str, source: str) -> None:
        self._record(host, protocol, ip, True, source)
        try:
            self._sink.put_nowait(("block", host, protocol, ip, source))
        except queue.Full:
            pass

    def count_reset(self) -> None:
        with self._lock:
            self.resets_sent += 1

    def count_quic_drop(self) -> None:
        with self._lock:
            self.quic_dropped += 1

    def note_ech(self, sni: str) -> None:
        now = time.monotonic()
        with self._lock:
            self.ech_seen += 1
            if now - self._ech_logged.get(sni, 0) < 300:
                return
            self._ech_logged[sni] = now
            if len(self._ech_logged) > 1000:
                self._ech_logged.clear()
        log.info("ClientHello con ECH hacia %s: el SNI visible puede ser el externo", sni)

    def _sink_loop(self) -> None:
        """Hilo de I/O lento (auditoría + notificaciones) fuera de la ruta de paquetes."""
        while not self._stop.is_set():
            item = self._sink.get()
            if item is None:
                break
            _, host, protocol, ip, source = item
            try:
                if self._audit:
                    self._audit.write("block", host=host, protocol=protocol, dst_ip=ip,
                                      rule_source=source, action="tcp_reset")
                if self._notifier:
                    self._notifier.notify_block(host, protocol)
            except Exception:  # noqa: BLE001
                log.exception("Fallo en el sink de eventos")

    # ------------------------------------------------------------------ snapshot para el panel
    def snapshot(self) -> dict:
        now_min = int(time.time() // 60)
        with self._lock:
            timeline = []
            for minute in range(now_min - 29, now_min + 1):
                inspected, blocked = self._timeline.get(minute, (0, 0))
                timeline.append({
                    "t": time.strftime("%H:%M", time.localtime(minute * 60)),
                    "inspected": inspected,
                    "blocked": blocked,
                })
            return {
                "version": APP_VERSION,
                "uptime_s": int(time.time() - self._started),
                "driver_status": self._driver_status,
                "blocked_count": self.blocked_count,
                "inspected_count": self.inspected_count,
                "resets_sent": self.resets_sent,
                "quic_dropped": self.quic_dropped,
                "ech_seen": self.ech_seen,
                "total_signatures": len(self._feed_hosts) + len(self.blacklist),
                "last_update": self.last_update,
                "feeds": [dict(s) for s in self._feed_status.values()],
                "recent_events": list(self._events),
                "timeline": timeline,
                "top_blocked": [{"domain": d, "count": c} for d, c in self._top_blocked.most_common(8)],
                "whitelist": sorted(self.whitelist),
                "blacklist": sorted(self.blacklist),
            }
