"""Configuración global, rutas y ajustes persistentes (data/config.json)."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields

APP_NAME = "Sentinel L7 Firewall"
APP_ID = "SentinelL7Firewall"
APP_VERSION = "2.1.0"

# El panel SOLO escucha en loopback. No es configurable a propósito:
# la API no tiene autenticación.
DASHBOARD_HOST = "127.0.0.1"

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONFIG_VERSION = 3

# URLhaus exige una Auth-Key gratuita (https://auth.abuse.ch/). Pégala en "auth_key"
# dentro de data/config.json y reinicia. Sin clave, el feed se omite.
DEFAULT_FEEDS = [
    {"name": "openphish", "url": "https://openphish.com/feed.txt",
     "format": "text", "enabled": True},
    {"name": "phishing_database", "url": "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
     "format": "text", "enabled": True},
    {"name": "urlhaus",
     "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
     "format": "urlhaus_csv", "enabled": True, "auth_key": ""},
]


@dataclass(frozen=True)
class Paths:
    root: str = PROJECT_ROOT

    @property
    def data_dir(self) -> str:
        return os.path.join(self.root, "data")

    @property
    def cache_dir(self) -> str:
        return os.path.join(self.data_dir, "cache")

    @property
    def log_dir(self) -> str:
        return os.path.join(self.data_dir, "logs")

    @property
    def config_file(self) -> str:
        return os.path.join(self.data_dir, "config.json")

    @property
    def whitelist_file(self) -> str:
        return os.path.join(self.data_dir, "custom_whitelist.txt")

    @property
    def blacklist_file(self) -> str:
        return os.path.join(self.data_dir, "custom_blacklist.txt")

    def ensure(self) -> None:
        for directory in (self.data_dir, self.cache_dir, self.log_dir):
            os.makedirs(directory, exist_ok=True)


@dataclass
class Settings:
    dashboard_port: int = 8765
    block_quic: bool = True            # descarta UDP/443 para forzar fallback a TLS/TCP
    notifications: bool = True
    notify_cooldown_s: int = 5
    feed_refresh_hours: float = 6.0
    feed_timeout_s: int = 20
    feed_max_bytes: int = 64 * 1024 * 1024
    max_flows: int = 50_000
    flow_ttl_s: int = 1800
    max_recent_events: int = 1000
    domain_inventory_max: int = 20_000
    config_version: int = CONFIG_VERSION
    feeds: list = field(default_factory=lambda: [dict(f) for f in DEFAULT_FEEDS])

    @classmethod
    def load(cls, path: str) -> "Settings":
        settings = cls()
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                known = {f.name for f in fields(cls)}
                outdated = data.get("config_version", 0) < CONFIG_VERSION
                # Una config antigua conserva sus ajustes, pero adopta los feeds nuevos.
                skip = {"feeds", "max_recent_events", "config_version"} if outdated else set()
                for key, value in data.items():
                    if key in known and key not in skip:
                        setattr(settings, key, value)
                if outdated:
                    settings.config_version = CONFIG_VERSION
                    settings.save(path)
            except (OSError, ValueError):
                pass  # config corrupta: se usan los valores por defecto
        else:
            settings.save(path)
        return settings

    def save(self, path: str) -> None:
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(asdict(self), fh, indent=2, ensure_ascii=False)
        except OSError:
            pass
