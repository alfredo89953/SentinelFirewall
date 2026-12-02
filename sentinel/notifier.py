"""Notificaciones nativas de Windows (winotify) con cooldown por dominio."""
from __future__ import annotations

import logging
import time

from .config import APP_NAME

log = logging.getLogger("sentinel.notifier")


class Notifier:
    def __init__(self, enabled: bool = True, cooldown_s: float = 5):
        self.enabled = enabled
        self._cooldown = cooldown_s
        self._last: dict[str, float] = {}

    def notify_block(self, host: str, protocol: str) -> None:
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self._last.get(host, 0) < self._cooldown:
            return
        self._last[host] = now
        if len(self._last) > 1000:
            self._last.clear()
        self._toast("Amenaza bloqueada", f"Bloqueado: {host} ({protocol})\nGestiónalo desde el panel web.")

    def notify_info(self, title: str, message: str) -> None:
        if self.enabled:
            self._toast(title, message)

    @staticmethod
    def _toast(title: str, message: str) -> None:
        try:
            from winotify import Notification, audio

            toast = Notification(app_id=APP_NAME, title=title, msg=message, duration="short")
            toast.set_audio(audio.Default, loop=False)
            toast.show()
        except Exception:  # noqa: BLE001
            log.debug("No se pudo mostrar la notificación", exc_info=True)
