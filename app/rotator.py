"""Автопереключение прокси и контроль «здоровья» активного сервера."""
from __future__ import annotations

import threading
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

from . import httpclient
from .models import ALIVE, ANON_RANK, Proxy


class Rotator:
    def __init__(self, store, settings, gateway, emit: Callable[..., None], system_proxy=None):
        self.store = store
        self.settings = settings
        self.gateway = gateway
        self.emit = emit
        self.system_proxy = system_proxy
        self.active: Optional[Proxy] = None
        self.enabled = False
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_switch = 0.0
        self._last_health = 0.0
        self._fail_streak = 0
        self._history: list[str] = []
        self.switch_count = 0
        self.lock = threading.RLock()

    # ---------- выбор ----------
    def candidates(self) -> list[Proxy]:
        cfg = self.settings.section("rotation")
        max_lat = int(cfg.get("max_latency_ms", 3000) or 0)
        min_anon = cfg.get("min_anonymity", "")
        countries = {c.upper() for c in (cfg.get("countries") or [])}
        schemes = set(cfg.get("schemes") or ["http", "https", "socks4", "socks5"])
        only_fav = bool(cfg.get("only_favorites", False))
        need_https = bool(cfg.get("require_https", False))
        out = []
        for p in self.store.all():
            if p.status != ALIVE:
                continue
            if p.scheme not in schemes:
                continue
            if only_fav and not p.favorite:
                continue
            if need_https and not p.https_ok:
                continue
            if max_lat and (p.latency_ms is None or p.latency_ms > max_lat):
                continue
            if min_anon and ANON_RANK.get(p.anonymity, 0) < ANON_RANK.get(min_anon, 0):
                continue
            if countries and p.country.upper() not in countries:
                continue
            out.append(p)
        # Measured response latency is the primary selection criterion.
        # Quality is only a tie-breaker; unmeasured proxies sort last.
        out.sort(key=lambda p: (
            p.latency_ms is None,
            p.latency_ms if p.latency_ms is not None else 10 ** 9,
            -p.quality(),
        ))
        return out

    def pick_next(self) -> Optional[Proxy]:
        cands = self.candidates()
        if not cands:
            return None
        if self.active is None or not self.settings.get("rotation.avoid_repeat", True):
            return cands[0]
        for p in cands:
            if p.key != self.active.key and p.key not in self._history[-5:]:
                return p
        for p in cands:
            if p.key != self.active.key:
                return p
        return cands[0]

    # ---------- применение ----------
    def activate(self, p: Proxy, reason: str = "вручную") -> bool:
        with self.lock:
            if self.settings.get("rotation.require_https", False) and not p.https_ok:
                self.emit("error", message=(
                    f"{p.address} не подключён: прокси не прошёл проверку HTTPS (CONNECT). "
                    "Проверьте сервер повторно или отключите требование HTTPS в настройках."
                ))
                return False
            ok, msg = self.gateway.set_upstream(p)
            if ok and self.system_proxy is not None and self.settings.get("windows.apply_system_proxy", True):
                ok, msg = self.system_proxy.apply_gateway(self.gateway.host, self.gateway.port)
                if not ok:
                    self.gateway.set_direct()
                    self.emit("error", message=msg)
                    return False
            if ok:
                self.active = p
                self._last_switch = time.time()
                self._last_health = time.time()
                self._fail_streak = 0
                self.switch_count += 1
                self._history.append(p.key)
                self._history = self._history[-20:]
                self.emit("activated", proxy=p, message=f"{p.address} ({reason})", detail=msg)
            else:
                self.emit("error", message=msg)
            return ok

    def deactivate(self) -> bool:
        with self.lock:
            # Restore WinINET before switching the gateway to direct mode. If
            # restoration fails, keep the active upstream available for retry.
            if self.system_proxy is not None and self.settings.get("windows.apply_system_proxy", True):
                restored, restore_message = self.system_proxy.disable()
                if not restored:
                    self.emit("error", message=restore_message)
                    if self.system_proxy.applied_state is None:
                        self.active = None
                    self._fail_streak = 0
                    return False
            else:
                restore_message = ""
            ok, msg = self.gateway.set_direct()
            if restore_message:
                msg = f"{msg}; {restore_message}"
            self.active = None
            self._fail_streak = 0
            self.emit("deactivated", message=msg)
            return ok

    def switch_now(self, reason: str = "вручную") -> bool:
        p = self.pick_next()
        if p is None:
            self.emit("log", message="Нет подходящих рабочих прокси для переключения")
            return False
        return self.activate(p, reason)

    # ---------- фоновый цикл ----------
    def set_rotation(self, enabled: bool) -> None:
        self.enabled = enabled
        self.settings.set("rotation.enabled", enabled)
        self._wake.set()
        self.emit("rotation", message="Автопереключение включено" if enabled else "Автопереключение выключено",
                  enabled=enabled)
        if enabled and self.active is None:
            self.switch_now("автовыбор")

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="rotator", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def join(self, timeout: float = 1.0) -> None:
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            if self._stop.is_set():
                break
            cfg = self.settings.section("rotation")
            now = time.time()
            try:
                if self.enabled and now - self._last_switch >= max(10, int(cfg.get("interval_sec", 60))):
                    self.switch_now("автопереключение")
                if self.active is not None and now - self._last_health >= max(5, int(cfg.get("health_check_sec", 20))):
                    self._health_check()
            except Exception as e:
                self.emit("log", message=f"Сбой автопереключения: {e}")

    def _health_check(self) -> None:
        p = self.active
        if p is None:
            return
        self._last_health = time.time()
        url = self.settings.get("targets.http_url", "http://cp.cloudflare.com/generate_204")
        try:
            timeout = max(3.0, min(15.0, int(self.settings.get("checker.timeout_ms", 10000)) / 1000))
        except (TypeError, ValueError):
            timeout = 10.0
        r = httpclient.fetch(p, url, timeout=timeout, max_bytes=4096)
        alive = bool(r.status and 200 <= r.status < 400)
        p.checks += 1
        p.last_check = time.time()
        if alive:
            p.latency_ms = r.elapsed_ms
            p.status = ALIVE
            p.successes += 1
            p.fails = 0
            self._fail_streak = 0
            self.emit("health", proxy=p, ok=True, message=f"{p.address}: {r.elapsed_ms} мс")
        else:
            p.fails += 1
            self._fail_streak += 1
            self.emit("health", proxy=p, ok=False,
                      message=f"{p.address} не отвечает ({r.error or r.status})")
            threshold = max(1, min(5, int(self.settings.get("rotation.fail_threshold", 2) or 2)))
            if self._fail_streak >= threshold:
                p.status = "dead"
                p.error = r.error or "Не отвечает"
                self.store.touch()
                self.emit("log", message=f"Активный прокси {p.address} помечен нерабочим — ищу замену")
                if not self.switch_now("отказ активного"):
                    self.deactivate()
        self.store.touch()
