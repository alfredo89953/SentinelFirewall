"""Orquestación de la aplicación: arranque, ciclo de vida y apagado ordenado."""
from __future__ import annotations

import logging
import os
import sys
import webbrowser

from . import autostart, winutils
from .config import APP_ID, APP_NAME, APP_VERSION, DASHBOARD_HOST, Paths, Settings
from .dashboard import DashboardServer
from .logging_setup import AuditLog, setup_logging
from .notifier import Notifier
from .packet_worker import PacketFilterWorker
from .procinfo import ProcessResolver
from .threat_engine import ThreatEngine
from .tray import FirewallTray

log = logging.getLogger("sentinel.app")


def main(argv: list[str]) -> int:
    if not winutils.is_admin():
        winutils.elevate_and_exit(argv)

    paths = Paths()
    paths.ensure()
    setup_logging(paths)

    script = os.path.abspath(sys.argv[0])
    if "--install-autostart" in argv:
        ok, message = autostart.install(script, paths.root)
        winutils.message_box(APP_NAME, message, error=not ok)
        return 0 if ok else 1
    if "--remove-autostart" in argv:
        ok, message = autostart.remove()
        winutils.message_box(APP_NAME, message, error=not ok)
        return 0 if ok else 1

    settings = Settings.load(paths.config_file)

    mutex, already_running = winutils.acquire_single_instance("Global\\" + APP_ID)
    if already_running:
        webbrowser.open(f"http://{DASHBOARD_HOST}:{settings.dashboard_port}")
        return 0

    try:
        return _run(paths, settings)
    except Exception:  # noqa: BLE001
        log.exception("Fallo fatal")
        winutils.message_box(
            APP_NAME, f"Error fatal. Revisa los logs en:\n{paths.log_dir}", error=True
        )
        return 1
    finally:
        del mutex


def _run(paths: Paths, settings: Settings) -> int:
    audit = AuditLog(os.path.join(paths.log_dir, "audit.jsonl"))
    notifier = Notifier(settings.notifications, settings.notify_cooldown_s)
    engine = ThreatEngine(paths, settings, audit, notifier)
    engine.load_cache()
    engine.load_domains()
    resolver = ProcessResolver(on_refresh=engine.backfill_processes)
    engine.set_resolver(resolver)
    resolver.start()
    engine.start()

    dashboard = DashboardServer(engine, settings.dashboard_port)
    dashboard.start()

    worker = PacketFilterWorker(engine, settings)
    worker.start()

    audit.write("startup", version=APP_VERSION, block_quic=settings.block_quic)
    log.info("%s v%s iniciado", APP_NAME, APP_VERSION)

    stopped = False

    def shutdown() -> None:
        nonlocal stopped
        if stopped:
            return
        stopped = True
        log.info("Apagando...")
        audit.write("shutdown")
        worker.stop()
        resolver.stop()
        dashboard.stop()
        engine.stop()

    tray = FirewallTray(settings, paths, engine, shutdown)
    try:
        tray.run()
    finally:
        shutdown()
    return 0
