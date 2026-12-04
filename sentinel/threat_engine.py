"""Motor de inteligencia de amenazas: listas, feeds, veredictos, inventario y alertas.

Prioridad de evaluación:
    1. Lista blanca (custom_whitelist.txt)   -> permite siempre
    2. Lista negra manual (custom_blacklist.txt)
    3. Feeds públicos (OpenPhish, Phishing.Database, URLhaus...)
Sin dependencias de Windows: notificaciones y atribución de procesos se inyectan.
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass

from .config import APP_VERSION, Paths, Settings
from .feeds import parse_feed
from .heuristics import analyze_domain, risk_level
from .parsers import is_ech_public_name
from .hostnames import normalize_entry  # noqa: F401  (re-exportado)

log = logging.getLogger("sentinel.engine")


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    source: str = "none"  # whitelist | custom | feed | none


ALLOW_NONE = Verdict(False, "none")
ALLOW_WHITELIST = Verdict(False, "whitelist")
BLOCK_CUSTOM = Verdict(True, "custom")
BLOCK_FEED = Verdict(True, "feed")


def _safe_name(name: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", name.lower()) or "feed"


def _fmt_dt(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


class ThreatEngine:
    def __init__(self, paths: Paths, settings: Settings, audit=None, notifier=None):
        self._paths = paths
        self._settings = settings
        self._audit = audit
        self._notifier = notifier
        self._resolver = None
        self._lock = threading.RLock()
        self._update_lock = threading.Lock()
        self._stop = threading.Event()

        self._feed_sets: dict[str, set[str]] = {}
        self._feed_hosts: set[str] = set()
        self._feed_status: dict[str, dict] = {
            f["name"]: {"name": f["name"], "ok": None, "count": 0, "updated": "—",
                        "error": "", "note": ""}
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
        self._proto = {"HTTP": 0, "HTTPS": 0}
        self._proc_stats: dict[str, list[int]] = {}
        self._events: deque = deque(maxlen=settings.max_recent_events)
        self._event_id = 0
        self._timeline: dict[int, list[int]] = {}
        self._top_blocked: Counter = Counter()
        self._domains: OrderedDict[str, dict] = OrderedDict()
        self._domains_dirty = False
        self._alerts: deque = deque(maxlen=300)
        self._alert_id = 0
        self._alert_last: dict[tuple, float] = {}
        self._burst: dict[str, deque] = {}
        self._ech_logged: dict[str, float] = {}
        self._started = time.time()
        self._driver_status = "starting"
        self._retry_delays = (2, 6)   # segundos entre reintentos de descarga

        self._sink: queue.Queue = queue.Queue(maxsize=5000)
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ ciclo de vida
    def set_resolver(self, resolver) -> None:
        self._resolver = resolver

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
        self.save_domains()

    def set_driver_status(self, status: str) -> None:
        with self._lock:
            self._driver_status = status
            if status.startswith("error"):
                self._alert("alta", "driver", f"Driver WinDivert: {status}", "", cooldown=60)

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

    def _download_feed(self, url: str, fmt: str) -> set[str]:
        if not url.lower().startswith("https://"):
            raise ValueError("solo se permiten feeds HTTPS")
        limit = self._settings.feed_max_bytes
        req = urllib.request.Request(url, headers={"User-Agent": f"SentinelFW/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=self._settings.feed_timeout_s) as resp:
            raw = resp.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("feed demasiado grande")
        return parse_feed(raw.decode("utf-8", "ignore"), fmt)

    def _fetch_with_retry(self, url: str, fmt: str) -> set[str]:
        """Reintenta ante errores transitorios (5xx, 429, red). Un 4xx o un feed inválido no se reintenta."""
        error: Exception | None = None
        for attempt in range(len(self._retry_delays) + 1):
            try:
                return self._download_feed(url, fmt)
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429:
                    raise
                error = exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                error = exc
            if attempt < len(self._retry_delays):
                self._stop.wait(self._retry_delays[attempt])
        raise error  # type: ignore[misc]

    def update_feeds(self, notify: bool = False) -> dict:
        if not self._update_lock.acquire(blocking=False):
            return {"ok": False, "busy": True}
        try:
            updated = 0
            failed = 0
            for feed in self._settings.feeds:
                name = feed["name"]
                key = feed.get("auth_key") or os.environ.get(f"SENTINEL_{name.upper()}_KEY", "")
                url = feed["url"]
                if not feed.get("enabled", True):
                    self._set_feed_note(name, "Deshabilitado en config.json")
                    continue
                if "{auth_key}" in url:
                    if not key:
                        self._set_feed_note(name, "Requiere Auth-Key gratuita (auth.abuse.ch): "
                                                  "usa la variable SENTINEL_URLHAUS_KEY o data/config.json")
                        continue
                    url = url.replace("{auth_key}", key)
                try:
                    hosts = self._fetch_with_retry(url, feed.get("format", "text"))
                    if not hosts:
                        raise ValueError("feed vacío o formato no reconocido")
                except Exception as exc:  # noqa: BLE001
                    message = str(exc).replace(key, "***") if key else str(exc)
                    failed += 1
                    log.warning("Feed %s falló: %s", name, message)
                    with self._lock:
                        self._feed_status[name].update(ok=False, error=message, note="")
                        self._alert("media", "feed_error", f"Feed {name} falló: {message}", name,
                                    cooldown=3600)
                    continue
                with self._lock:
                    self._feed_sets[name] = hosts
                    self._rebuild_feed_hosts()
                    self._feed_status[name].update(
                        ok=True, count=len(hosts), error="", note="",
                        updated=datetime.datetime.now().strftime("%H:%M:%S"),
                    )
                self._write_atomic(
                    os.path.join(self._paths.cache_dir, _safe_name(name) + ".txt"), sorted(hosts)
                )
                updated += 1
            if updated:
                self.last_update = datetime.datetime.now().strftime("%H:%M:%S")
            total = self.total_signatures()
            log.info("Feeds actualizados: %d, firmas: %d", updated, total)
            if self._audit:
                self._audit.write("feeds_updated", feeds_ok=updated, signatures=total)
            if notify and self._notifier:
                self._notifier.notify_info("Listas actualizadas", f"Base de firmas: {total:,} entradas.")
            return {"ok": updated > 0, "feeds_updated": updated, "failed": failed, "signatures": total}
        finally:
            self._update_lock.release()

    def _set_feed_note(self, name: str, note: str) -> None:
        with self._lock:
            self._feed_status[name].update(ok=None, note=note, error="")

    def update_feeds_async(self, notify: bool = False) -> None:
        threading.Thread(target=self.update_feeds, args=(notify,), name="feed-update", daemon=True).start()

    def total_signatures(self) -> int:
        with self._lock:
            return len(self._feed_hosts) + len(self.blacklist)

    def _scheduler_loop(self) -> None:
        interval = max(0.25, float(self._settings.feed_refresh_hours)) * 3600
        retry_soon = 900  # si algún feed falló, reintenta en 15 min en vez de esperar horas
        result = self.update_feeds()
        while not self._stop.wait(retry_soon if result.get("failed") else interval):
            result = self.update_feeds()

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
    @staticmethod
    def _add_unique(items: list, value: str, cap: int) -> None:
        if value and value not in items and len(items) < cap:
            items.append(value)

    def _count_process(self, name: str, blocked: bool) -> None:
        stats = self._proc_stats.setdefault(name, [0, 0])
        stats[0] += 1
        if blocked:
            stats[1] += 1
        if len(self._proc_stats) > 500:
            keep = sorted(self._proc_stats.items(), key=lambda kv: -kv[1][0])[:200]
            self._proc_stats = dict(keep)

    def _touch_domain(self, host, protocol, ip, blocked, source, ech, now):
        rec = self._domains.get(host)
        is_new = rec is None
        if is_new:
            flags = analyze_domain(host)
            rec = {"domain": host, "first_seen": now, "last_seen": now, "hits": 0, "blocked": 0,
                   "protocols": [], "ips": [], "ech": False, "processes": [],
                   "last_action": "", "reason": "", "flags": flags, "risk": risk_level(flags)}
            self._domains[host] = rec
            while len(self._domains) > self._settings.domain_inventory_max:
                self._domains.popitem(last=False)
        ech_first = bool(ech) and not rec["ech"]
        rec["last_seen"] = now
        rec["hits"] += 1
        if blocked:
            rec["blocked"] += 1
        self._add_unique(rec["protocols"], protocol, 4)
        self._add_unique(rec["ips"], ip, 8)
        if ech:
            rec["ech"] = True
        rec["last_action"] = "BLOQUEADO" if blocked else "PERMITIDO"
        rec["reason"] = source if blocked else ""
        self._domains.move_to_end(host)
        self._domains_dirty = True
        return rec, is_new, ech_first

    def _record(self, host, protocol, ip, blocked, source, src_port=0, ech=False) -> None:
        now = time.time()
        proc = self._resolver.lookup(src_port) if (self._resolver and src_port) else None
        with self._lock:
            self.inspected_count += 1
            self._proto[protocol] = self._proto.get(protocol, 0) + 1
            minute = int(now // 60)
            bucket = self._timeline.setdefault(minute, [0, 0])
            bucket[0] += 1
            if blocked:
                self.blocked_count += 1
                bucket[1] += 1
                self._top_blocked[host] += 1
                if len(self._top_blocked) > 2000:
                    self._top_blocked = Counter(dict(self._top_blocked.most_common(500)))
            rec, is_new, ech_first = self._touch_domain(host, protocol, ip, blocked, source, ech, now)
            if proc:
                self._count_process(proc["name"], blocked)
                self._add_unique(rec["processes"], proc["name"], 5)
            self._event_id += 1
            self._events.appendleft({
                "id": self._event_id,
                "ts": now,
                "time": time.strftime("%H:%M:%S", time.localtime(now)),
                "action": "BLOQUEADO" if blocked else "PERMITIDO",
                "protocol": protocol,
                "domain": host,
                "dst_ip": ip,
                "src_port": src_port,
                "process": proc["name"] if proc else "",
                "pid": proc["pid"] if proc else 0,
                "risk": rec["risk"],
                "ech": bool(ech),
                "reason": source if blocked else "",
            })
            self._raise_alerts(rec, host, blocked, source, is_new, ech_first, now)
            if len(self._timeline) > 90:
                for key in [k for k in self._timeline if k < minute - 60]:
                    del self._timeline[key]

    def record_allowed(self, host: str, protocol: str, ip: str, src_port: int = 0,
                       ech: bool = False) -> None:
        self._record(host, protocol, ip, False, "", src_port, ech)

    def report_block(self, host: str, protocol: str, ip: str, source: str, src_port: int = 0) -> None:
        self._record(host, protocol, ip, True, source, src_port)
        try:
            self._sink.put_nowait(("block", host, protocol, ip, source))
        except queue.Full:
            pass

    def backfill_processes(self) -> None:
        """Completa el proceso de eventos recientes cuya conexión aún no estaba en la tabla."""
        if not self._resolver:
            return
        now = time.time()
        with self._lock:
            for ev in self._events:
                if now - ev["ts"] > 60:
                    break
                if ev["process"] or not ev["src_port"]:
                    continue
                proc = self._resolver.lookup(ev["src_port"])
                if not proc:
                    continue
                ev["process"], ev["pid"] = proc["name"], proc["pid"]
                self._count_process(proc["name"], ev["action"] == "BLOQUEADO")
                rec = self._domains.get(ev["domain"])
                if rec:
                    self._add_unique(rec["processes"], proc["name"], 5)
                    self._domains_dirty = True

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
        log.info("ECH real: el destino detrás de %s no es visible", sni)

    # ------------------------------------------------------------------ alertas
    def _alert(self, severity: str, kind: str, message: str, host: str, cooldown: float = 600) -> None:
        now = time.time()
        key = (kind, host)
        with self._lock:
            if now - self._alert_last.get(key, 0) < cooldown:
                return
            self._alert_last[key] = now
            if len(self._alert_last) > 2000:
                self._alert_last.clear()
            self._alert_id += 1
            self._alerts.appendleft({
                "id": self._alert_id, "ts": now,
                "time": time.strftime("%H:%M:%S", time.localtime(now)),
                "severity": severity, "kind": kind, "message": message, "host": host,
            })
        try:
            self._sink.put_nowait(("alert", severity, kind, message, host))
        except queue.Full:
            pass

    def _raise_alerts(self, rec, host, blocked, source, is_new, ech_first, now) -> None:
        if blocked and source == "feed":
            self._alert("alta", "threat_intel", f"Coincidencia con feed de amenazas: {host}", host)
        if is_new and rec["risk"] in ("alto", "medio"):
            severity = "media" if rec["risk"] == "alto" else "baja"
            self._alert(severity, "suspicious_domain",
                        f"Dominio con señales sospechosas ({', '.join(rec['flags'])}): {host}",
                        host, cooldown=3600)
        if ech_first and not blocked:
            self._alert("baja", "ech", f"ECH activo: el destino real detrás de {host} no es visible",
                        host, cooldown=3600)
        if blocked:
            window = self._burst.setdefault(host, deque(maxlen=50))
            window.append(now)
            recent = sum(1 for t in window if now - t <= 60)
            if recent >= 15:
                self._alert("media" if source == "feed" else "baja", "burst",
                            f"Ráfaga de bloqueos hacia {host}: {recent} en 60 s "
                            "(reintentos del cliente o posible beaconing)", host, cooldown=300)
            if len(self._burst) > 1000:
                self._burst.clear()

    def alerts(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return [dict(a) for a in list(self._alerts)[:limit]]

    # ------------------------------------------------------------------ persistencia del inventario
    def _domains_path(self) -> str:
        return os.path.join(self._paths.data_dir, "domains.json")

    def save_domains(self) -> None:
        with self._lock:
            if not self._domains_dirty:
                return
            data = [dict(r) for r in self._domains.values()]
            self._domains_dirty = False
        self._write_atomic(self._domains_path(), [json.dumps(data, ensure_ascii=False)])

    def load_domains(self) -> None:
        path = self._domains_path()
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            records = sorted((r for r in data if isinstance(r, dict) and r.get("domain")),
                             key=lambda r: r.get("last_seen", 0))
            with self._lock:
                for rec in records[-self._settings.domain_inventory_max:]:
                    flags = rec.get("flags") or analyze_domain(rec["domain"])
                    rec.setdefault("first_seen", 0)
                    rec.setdefault("last_seen", 0)
                    rec.update(hits=rec.get("hits", 0), blocked=rec.get("blocked", 0),
                               protocols=rec.get("protocols", []), ips=rec.get("ips", []),
                               ech=bool(rec.get("ech")) and is_ech_public_name(rec["domain"]), processes=rec.get("processes", []),
                               last_action=rec.get("last_action", ""), reason=rec.get("reason", ""),
                               flags=flags, risk=risk_level(flags))
                    self._domains[rec["domain"]] = rec
            log.info("Inventario restaurado: %d dominios", len(self._domains))
        except (OSError, ValueError, TypeError):
            log.exception("No se pudo restaurar el inventario de dominios")

    def _sink_loop(self) -> None:
        """Hilo de I/O lento (auditoría, notificaciones, guardado) fuera de la ruta de paquetes."""
        last_save = time.monotonic()
        while not self._stop.is_set():
            try:
                item = self._sink.get(timeout=5)
            except queue.Empty:
                item = False
            if item is None:
                break
            if item:
                try:
                    self._handle_sink_item(item)
                except Exception:  # noqa: BLE001
                    log.exception("Fallo en el sink de eventos")
            if time.monotonic() - last_save > 60:
                self.save_domains()
                last_save = time.monotonic()

    def _handle_sink_item(self, item: tuple) -> None:
        if item[0] == "block":
            _, host, protocol, ip, source = item
            if self._audit:
                self._audit.write("block", host=host, protocol=protocol, dst_ip=ip,
                                  rule_source=source, action="tcp_reset")
            if self._notifier:
                self._notifier.notify_block(host, protocol)
        elif item[0] == "alert" and self._audit:
            _, severity, kind, message, host = item
            self._audit.write("alert", severity=severity, kind=kind, host=host, message=message)

    # ------------------------------------------------------------------ consultas para el panel
    def query_events(self, action: str = "all", q: str = "", limit: int = 500) -> list[dict]:
        q = q.strip().lower()
        out = []
        with self._lock:
            for ev in self._events:
                if action == "blocked" and ev["action"] != "BLOQUEADO":
                    continue
                if q and q not in ev["domain"] and q not in ev["dst_ip"] and q not in ev["process"].lower():
                    continue
                out.append(dict(ev))
                if len(out) >= limit:
                    break
        return out

    _SORTS = {
        "hits": lambda r: -r["hits"],
        "recent": lambda r: -r["last_seen"],
        "blocked": lambda r: (-r["blocked"], -r["hits"]),
        "first": lambda r: -r["first_seen"],
        "name": lambda r: r["domain"],
    }

    def query_domains(self, sort: str = "hits", q: str = "", flt: str = "all",
                      limit: int = 500) -> dict:
        q = q.strip().lower()
        now = time.time()
        with self._lock:
            rows = []
            for r in self._domains.values():
                if q and q not in r["domain"] and not any(q in p.lower() for p in r["processes"]):
                    continue
                if flt == "risk" and r["risk"] == "ninguno":
                    continue
                if flt == "ech" and not r["ech"]:
                    continue
                if flt == "blocked" and not r["blocked"]:
                    continue
                if flt == "new" and now - r["first_seen"] > 600:
                    continue
                if flt == "http" and "HTTP" not in r["protocols"]:
                    continue
                rows.append(r)
            total = len(rows)
            rows.sort(key=self._SORTS.get(sort, self._SORTS["hits"]))
            selected = [dict(r) for r in rows[:limit]]
        for r in selected:
            verdict = self.evaluate(r["domain"])
            r["policy"] = "whitelist" if verdict.source == "whitelist" else ("blocked" if verdict.blocked else "none")
            r["policy_source"] = verdict.source
            r["first_seen_str"] = _fmt_dt(r["first_seen"])
            r["last_seen_str"] = _fmt_dt(r["last_seen"])
        return {"total": total, "unique": len(self._domains), "rows": selected}

    def snapshot(self) -> dict:
        now_min = int(time.time() // 60)
        with self._lock:
            timeline = []
            for minute in range(now_min - 29, now_min + 1):
                inspected, blocked = self._timeline.get(minute, (0, 0))
                timeline.append({"t": time.strftime("%H:%M", time.localtime(minute * 60)),
                                 "inspected": inspected, "blocked": blocked})
            top_processes = sorted(self._proc_stats.items(), key=lambda kv: -kv[1][0])[:8]
            return {
                "version": APP_VERSION,
                "uptime_s": int(time.time() - self._started),
                "driver_status": self._driver_status,
                "process_attribution": bool(self._resolver and self._resolver.available),
                "blocked_count": self.blocked_count,
                "inspected_count": self.inspected_count,
                "unique_domains": len(self._domains),
                "alerts_count": len(self._alerts),
                "resets_sent": self.resets_sent,
                "quic_dropped": self.quic_dropped,
                "ech_seen": self.ech_seen,
                "protocols": dict(self._proto),
                "total_signatures": len(self._feed_hosts) + len(self.blacklist),
                "last_update": self.last_update,
                "feeds": [dict(s) for s in self._feed_status.values()],
                "recent_events": list(self._events)[:12],
                "timeline": timeline,
                "top_blocked": [{"domain": d, "count": c} for d, c in self._top_blocked.most_common(8)],
                "top_processes": [{"name": n, "inspected": s[0], "blocked": s[1]} for n, s in top_processes],
                "whitelist": sorted(self.whitelist),
                "blacklist": sorted(self.blacklist),
            }
