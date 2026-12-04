"""Servidor HTTP local del panel de monitoreo (solo loopback) + API JSON.

Protecciones: validación de Host (anti DNS-rebinding), validación de Origin (anti CSRF),
POST solo con application/json, límite de cuerpo, CSP estricta y cabeceras de seguridad.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .config import DASHBOARD_HOST
from .threat_engine import ThreatEngine

log = logging.getLogger("sentinel.dashboard")

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
MAX_BODY = 8192

_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
}

_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_EVENT_COLS = ["time", "action", "protocol", "domain", "dst_ip", "src_port", "process", "pid",
               "risk", "ech", "reason"]
_DOMAIN_COLS = ["domain", "hits", "blocked", "first_seen_str", "last_seen_str", "protocols", "ips",
                "processes", "flags", "risk", "ech", "policy", "last_action"]


def _csv_cell(value) -> str:
    if isinstance(value, (list, tuple)):
        value = ";".join(str(v) for v in value)
    text = str(value)
    # Neutraliza inyección de fórmulas al abrir el CSV en Excel.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _to_csv(columns: list[str], rows: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_cell(row.get(c, "")) for c in columns])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM: Excel detecta UTF-8


def _load_assets() -> dict[str, tuple[bytes, str]]:
    assets = {}
    for route, (filename, ctype) in _STATIC.items():
        with open(os.path.join(WEB_DIR, filename), "rb") as fh:
            assets[route] = (fh.read(), ctype)
    return assets


def _make_handler(engine: ThreatEngine, port: int, assets: dict):
    allowed_hosts = {f"{DASHBOARD_HOST}:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "SentinelDashboard"

        def log_message(self, format, *args):  # noqa: A002
            pass

        # ---- helpers
        def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for name, value in {**_SECURITY_HEADERS, **(extra or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload) -> None:
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

        def _guard(self) -> bool:
            if self.headers.get("Host", "") not in allowed_hosts:
                self._json(403, {"ok": False, "message": "Host no permitido"})
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                self._json(403, {"ok": False, "message": "Origen no permitido"})
                return False
            return True

        @staticmethod
        def _arg(qs: dict, name: str, default: str = "", maxlen: int = 100) -> str:
            return qs.get(name, [default])[0][:maxlen]

        @staticmethod
        def _int(qs: dict, name: str, default: int, lo: int, hi: int) -> int:
            try:
                return max(lo, min(hi, int(qs.get(name, [default])[0])))
            except ValueError:
                return default

        # ---- métodos
        def do_GET(self):  # noqa: N802
            if not self._guard():
                return
            parsed = urlsplit(self.path)
            path, qs = parsed.path, parse_qs(parsed.query)

            if path in assets:
                body, ctype = assets[path]
                self._send(200, body, ctype)
            elif path == "/api/stats":
                self._json(200, engine.snapshot())
            elif path == "/api/events":
                self._json(200, engine.query_events(
                    self._arg(qs, "action", "all"), self._arg(qs, "q"), self._int(qs, "limit", 500, 1, 1000)))
            elif path == "/api/domains":
                self._json(200, engine.query_domains(
                    self._arg(qs, "sort", "hits"), self._arg(qs, "q"), self._arg(qs, "filter", "all"),
                    self._int(qs, "limit", 500, 1, 2000)))
            elif path == "/api/alerts":
                self._json(200, engine.alerts())
            elif path == "/api/export/events.csv":
                rows = engine.query_events("all", "", 1000)
                self._send(200, _to_csv(_EVENT_COLS, rows), "text/csv; charset=utf-8",
                           {"Content-Disposition": 'attachment; filename="sentinel_eventos.csv"'})
            elif path == "/api/export/domains.csv":
                rows = engine.query_domains("hits", "", "all", 100000)["rows"]
                self._send(200, _to_csv(_DOMAIN_COLS, rows), "text/csv; charset=utf-8",
                           {"Content-Disposition": 'attachment; filename="sentinel_dominios.csv"'})
            elif path == "/api/health":
                self._json(200, {"ok": True})
            else:
                self._json(404, {"ok": False, "message": "No encontrado"})

        def do_POST(self):  # noqa: N802
            if not self._guard():
                return
            if not (self.headers.get("Content-Type", "")).lower().startswith("application/json"):
                self._json(415, {"ok": False, "message": "Se requiere application/json"})
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self._json(413, {"ok": False, "message": "Cuerpo inválido o demasiado grande"})
                return
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                self._json(400, {"ok": False, "message": "JSON inválido"})
                return

            path = urlsplit(self.path).path
            if path == "/api/rules":
                ok, message = engine.update_rule(
                    str(data.get("list", "")), str(data.get("action", "")), str(data.get("domain", ""))
                )
                self._json(200 if ok else 400, {"ok": ok, "message": message})
            elif path == "/api/update":
                engine.update_feeds_async(notify=False)
                self._json(202, {"ok": True, "message": "Actualización iniciada"})
            else:
                self._json(404, {"ok": False, "message": "No encontrado"})

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # silencia BrokenPipe, etc.
        log.debug("Error en conexión de %s", client_address, exc_info=True)


class DashboardServer(threading.Thread):
    def __init__(self, engine: ThreatEngine, port: int):
        super().__init__(name="dashboard", daemon=True)
        self._engine = engine
        self._port = port
        self._httpd: _Server | None = None

    def run(self) -> None:
        try:
            handler = _make_handler(self._engine, self._port, _load_assets())
            self._httpd = _Server((DASHBOARD_HOST, self._port), handler)
            log.info("Panel web en http://%s:%d", DASHBOARD_HOST, self._port)
            self._httpd.serve_forever()
        except Exception:  # noqa: BLE001
            log.exception("No se pudo iniciar el panel web (¿puerto %d en uso?)", self._port)

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
