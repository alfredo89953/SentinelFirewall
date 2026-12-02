"""Icono de bandeja del sistema (pystray)."""
from __future__ import annotations

import os
import webbrowser

import pystray
from PIL import Image, ImageDraw

from .config import APP_ID, APP_NAME, DASHBOARD_HOST, Paths, Settings
from .threat_engine import ThreatEngine


def create_shield_icon() -> Image.Image:
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    shield = [(32, 4), (56, 14), (52, 38), (32, 60), (12, 38), (8, 14)]
    draw.polygon(shield, fill=(16, 124, 65, 255), outline=(255, 255, 255, 255))
    draw.line([(22, 32), (29, 40), (44, 22)], fill=(255, 255, 255, 255), width=5)
    return img


class FirewallTray:
    def __init__(self, settings: Settings, paths: Paths, engine: ThreatEngine, on_exit):
        self._url = f"http://{DASHBOARD_HOST}:{settings.dashboard_port}"
        self._paths = paths
        self._engine = engine
        self._on_exit = on_exit
        self._icon = pystray.Icon(
            APP_ID,
            create_shield_icon(),
            APP_NAME,
            menu=pystray.Menu(
                pystray.MenuItem("Abrir panel (Monitor)", self._open_dashboard, default=True),
                pystray.MenuItem("Actualizar listas", self._update),
                pystray.MenuItem("Abrir carpeta de logs", self._open_logs),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Salir", self._exit),
            ),
        )

    def _open_dashboard(self, icon, item):
        webbrowser.open(self._url)

    def _update(self, icon, item):
        self._engine.update_feeds_async(notify=True)

    def _open_logs(self, icon, item):
        os.startfile(self._paths.log_dir)  # noqa: S606

    def _exit(self, icon, item):
        self._on_exit()
        self._icon.stop()

    def run(self) -> None:
        self._icon.run()
