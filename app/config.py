"""Настройки приложения и пути к данным пользователя."""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

APP_NAME = "ProxySwitcherNG"
APP_TITLE = "Proxy Switcher NG"
APP_VERSION = "1.6.19"


def data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    d = base / APP_NAME
    d.mkdir(parents=True, exist_ok=True)
    return d


def resource_path(rel: str) -> Path:
    """Путь к ресурсу внутри exe (PyInstaller) или рядом с исходниками."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / rel


DEFAULTS: dict = {
    "checker": {
        "workers": 1,
        "timeout_ms": 8000,
        "retries": 1,
        "auto_detect_type": False,
        "check_https": True,
        "check_post": False,
        "check_anonymity": True,
        "measure_speed": False,
        "verify_tls": True,
        "max_redirects": 3,
        "recheck_alive_only": False,
        "drop_dead_on_scan": False,
    },
    "targets": {
        "http_url": "http://cp.cloudflare.com/generate_204",
        "https_url": "https://cp.cloudflare.com/generate_204",
        "post_url": "http://httpbin.org/post",
        "judges": [
            "http://httpbin.org/get",
            "https://postman-echo.com/get",
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://api.ipify.org?format=json",
            "http://ip-api.com/json/?fields=query,countryCode,country,city,isp",
        ],
        "speed_url": "https://speed.cloudflare.com/__down?bytes=200000",
        "speed_bytes": 200000,
        "myip_urls": ["https://api.ipify.org", "https://ifconfig.me/ip"],
    },
    "rotation": {
        "enabled": False,
        "interval_sec": 60,
        "max_latency_ms": 3000,
        "min_anonymity": "anonymous",
        "countries": [],
        "schemes": ["http", "https", "socks4", "socks5"],
        "only_favorites": False,
        "require_https": False,
        "health_check_sec": 20,
        "fail_threshold": 2,
        "avoid_repeat": True,
    },
    "gateway": {
        "host": "127.0.0.1",
        "port": 17890,
        "timeout_sec": 20,
    },
    "windows": {
        "apply_system_proxy": True,
        "manage_browser_proxy": False,
        "restore_on_exit": True,
        "bypass_local": True,
        "bypass_list": "<local>;127.*;10.*;192.168.*",
        "clear_pac": True,
        "start_with_windows": False,
        "minimize_to_tray": True,
        "start_minimized": False,
    },
    "ui": {
        "theme": "dark",
        "font_size": 13,
        "hide_dead": False,
        "confirm_delete": True,
        "auto_scroll_log": True,
    },
    "geo": {"enabled": True, "cache_days": 30},
    "sources": [],          # заполняется sources.default_sources()
    "fetch": {"limit_per_source": 4000, "timeout_sec": 20, "auto_check": False,
              "auto_refresh": False, "refresh_interval_min": 60},
}


class Settings:
    """JSON-настройки с безопасной записью и доступом через точку."""

    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "config.json")
        self.lock = threading.RLock()
        self.data = copy.deepcopy(DEFAULTS)
        self.load()

    def load(self) -> None:
        with self.lock:
            if self.path.exists():
                try:
                    user = json.loads(self.path.read_text("utf-8"))
                    _deep_merge(self.data, user)
                except Exception:
                    # повреждённый конфиг не должен ронять приложение
                    try:
                        backup = self.path.with_name(self.path.name + f".broken-{int(time.time())}")
                        self.path.replace(backup)
                    except OSError:
                        pass

            # One-time conservative migration for profiles created by older builds.
            safety_version = int(self.data.get("network_safety_profile_version", 0) or 0)
            if safety_version < 1:
                self.data.setdefault("fetch", {})["auto_check"] = False
                self.data.setdefault("checker", {})["workers"] = 1
                self.data.setdefault("checker", {})["auto_detect_type"] = False
                self.data["network_safety_profile_version"] = 1
            if safety_version < 2:
                self.data["network_safety_profile_version"] = 2
            if safety_version < 3:
                # Restore legacy connection behavior: HTTPS CONNECT is optional, not a global gate.
                self.data.setdefault("rotation", {})["require_https"] = False
                self.data["network_safety_profile_version"] = 3
                self.save()

    def save(self) -> None:
        with self.lock:
            atomic_write_json(self.path, self.data)

    def get(self, dotted: str, default=None):
        node = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    def section(self, name: str) -> dict:
        return self.data.setdefault(name, {})


def _deep_merge(base: dict, extra: dict) -> None:
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


def atomic_write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
