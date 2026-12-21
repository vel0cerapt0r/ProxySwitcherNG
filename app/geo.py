"""Определение страны/города/провайдера по IP.

Пакетный запрос к ip-api.com (до 100 адресов за раз, лимит ~15 запросов/мин),
кэш на диске и мягкая деградация: если сервис недоступен — просто нет гео.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from .config import atomic_write_json, data_dir

FIELDS = "query,status,country,countryCode,city,isp"
BATCH_URL = "http://ip-api.com/batch?fields=" + FIELDS
MAX_BATCH = 100
MIN_INTERVAL = 4.2  # сек между запросами (лимит бесплатного тарифа)


class GeoResolver:
    def __init__(self, store, settings, on_update: Optional[Callable[[int], None]] = None,
                 cache_path: Path | None = None):
        self.store = store
        self.settings = settings
        self.on_update = on_update
        self.path = cache_path or (data_dir() / "geo_cache.json")
        self.enabled = bool(settings.get("geo.enabled", True))
        self.cache: dict[str, dict] = {}
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._load()

    # ---------- кэш ----------
    def _load(self) -> None:
        try:
            if self.path.exists():
                self.cache = json.loads(self.path.read_text("utf-8"))
        except Exception:
            self.cache = {}
        ttl = float(self.settings.get("geo.cache_days", 30)) * 86400
        now = time.time()
        self.cache = {k: v for k, v in self.cache.items() if now - v.get("ts", 0) < ttl}

    def save(self) -> None:
        with self._lock:
            data = dict(self.cache)
        try:
            atomic_write_json(self.path, data)
        except OSError:
            pass

    def lookup(self, ip: str) -> Optional[dict]:
        with self._lock:
            return self.cache.get(ip)

    # ---------- очередь ----------
    def enqueue(self, ip: str) -> None:
        if not self.enabled or not ip:
            return
        try:
            address = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return
        if not address.is_global:
            return
        ip = str(address)
        with self._lock:
            if ip in self.cache or ip in self._pending:
                return
            self._pending[ip] = time.time()
        self._wake.set()

    def apply_cached(self) -> int:
        """Заполняет гео из кэша для уже известных адресов."""
        n = 0
        with self._lock:
            cache = dict(self.cache)
        for p in self.store.all():
            info = cache.get(p.exit_ip) or cache.get(p.host)
            if info and not p.country:
                p.country = info.get("countryCode", "")
                p.country_name = info.get("country", "")
                p.city = info.get("city", "")
                p.isp = info.get("isp", "")[:60]
                n += 1
        if n:
            self.store.touch()
        return n

    # ---------- поток ----------
    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="geo", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def join(self, timeout: float = 1.0) -> None:
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))

    def _run(self) -> None:
        last_req = 0.0
        last_save = time.time()
        while not self._stop.is_set():
            self._wake.wait(timeout=2.0)
            self._wake.clear()
            if self._stop.is_set():
                break
            with self._lock:
                if not self._pending:
                    batch = []
                else:
                    batch = list(self._pending.keys())[:MAX_BATCH]
            if not batch:
                if time.time() - last_save > 60:
                    self.save()
                    last_save = time.time()
                continue
            wait = MIN_INTERVAL - (time.time() - last_req)
            if wait > 0:
                if self._stop.wait(wait):
                    break
            last_req = time.time()
            try:
                req = urllib.request.Request(
                    BATCH_URL, data=json.dumps(batch).encode(),
                    headers={"Content-Type": "application/json", "User-Agent": "ProxySwitcherNG/1.6.13 (Windows; IP geolocation lookup)"})
                opener = urllib.request.build_opener()
                with opener.open(req, timeout=20) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
            except Exception:
                # сервис недоступен/лимит — вернём адреса в очередь и подождём подольше
                self._stop.wait(30)
                continue
            got = 0
            with self._lock:
                for item in data if isinstance(data, list) else []:
                    ip = item.get("query")
                    if not ip:
                        continue
                    self._pending.pop(ip, None)
                    if item.get("status") != "success":
                        self.cache[ip] = {"ts": time.time(), "countryCode": "", "country": "",
                                          "city": "", "isp": ""}
                        continue
                    self.cache[ip] = {
                        "ts": time.time(),
                        "countryCode": (item.get("countryCode") or "").upper(),
                        "country": item.get("country") or "",
                        "city": item.get("city") or "",
                        "isp": (item.get("isp") or "")[:60],
                    }
                    got += 1
                for ip in batch:
                    self._pending.pop(ip, None)
            if got:
                n = self.apply_cached()
                if self.on_update and n:
                    self.on_update(n)
            if time.time() - last_save > 60:
                self.save()
                last_save = time.time()
        self.save()


def country_flag(code: str) -> str:
    """Двухбуквенный код → флаг-эмодзи (в Tk может не рисоваться, поэтому в UI — код)."""
    if not code or len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code.upper())
