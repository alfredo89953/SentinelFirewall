"""Logging operativo (rotativo) y bitácora de auditoría JSON Lines (SIEM-friendly)."""
from __future__ import annotations

import datetime
import json
import logging
import os
import socket
from logging.handlers import RotatingFileHandler

from .config import Paths


def setup_logging(paths: Paths) -> logging.Logger:
    logger = logging.getLogger("sentinel")
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    handler = RotatingFileHandler(
        os.path.join(paths.log_dir, "sentinel.log"),
        maxBytes=2 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-8s [%(threadName)s] %(message)s")
    )
    logger.addHandler(handler)
    return logger


class AuditLog:
    """Un evento por línea en JSON (UTC, ISO-8601). Listo para Splunk/ELK/Wazuh."""

    def __init__(self, path: str):
        self._hostname = socket.gethostname()
        self._logger = logging.getLogger("sentinel.audit")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        if not self._logger.handlers:
            handler = RotatingFileHandler(
                path, maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def write(self, event: str, **fields) -> None:
        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
            "sensor": self._hostname,
            "event": event,
            **fields,
        }
        self._logger.info(json.dumps(record, ensure_ascii=False))
