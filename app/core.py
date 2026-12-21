"""Ядро приложения: связывает хранилище, поиск, проверку, гео и переключение.

Не зависит от GUI — используется и графическим интерфейсом, и режимом --cli.
"""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from . import checker, sources as sources_mod
from .config import Settings
from .browser_bridge import BrowserBridgeServer
from .fetcher import FetchJob
from .geo import GeoResolver
from .history import EventHistory
from .models import ALIVE, Proxy
from .rotator import Rotator
from .storage import ProxyStore
from .proxy_gateway import LocalProxyGateway
from .winproxy import SystemProxy


@dataclass
class Event:
    kind: str
    data: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class Core:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()
        self.last_shutdown_error = ""
        self.store = ProxyStore()
        self.history = EventHistory()
        self.events: queue.Queue = queue.Queue()
        self.sources = sources_mod.load_sources(self.settings)
        self.geo = GeoResolver(self.store, self.settings, on_update=self._geo_updated)
        self.system_proxy = SystemProxy(self.settings)
        if self.system_proxy.backup_path.exists():
            if self.system_proxy.recover_stale_backup():
                self.emit("log", message="Восстановлены системные настройки прокси после предыдущего аварийного завершения")
            else:
                self.emit(
                    "error",
                    message=(
                        "Автоматическое восстановление системного прокси остановлено: "
                        + (self.system_proxy.last_error or "владение настройками не подтверждено")
                        + ". Текущие параметры Windows не изменены; резервная копия сохранена."
                    ),
                )
        gateway_port = int(self.settings.get("gateway.port", 17890) or 17890)
        self.browser_proxy_enabled = bool(self.settings.get("windows.manage_browser_proxy", False))
        self.gateway = LocalProxyGateway(port=gateway_port, emit=self.emit)
        self.browser_bridge = BrowserBridgeServer(
            self._browser_bridge_status, port=int(self.settings.get("gateway.bridge_port", 17892) or 17892)
        )
        # Bind local HTTP/SOCKS listeners only when the user enabled browser
        # integration. Manual proxy activation starts the gateway on demand.
        if self.browser_proxy_enabled:
            gateway_ok, gateway_message = self.gateway.start(None)
            self.emit("log" if gateway_ok else "error", message=gateway_message)
        self.rotator = Rotator(self.store, self.settings, self.gateway, self._rotator_event, self.system_proxy)
        self._start_browser_bridge()
        self.rotator.enabled = bool(self.settings.get("rotation.enabled", False))
        self.check_job: Optional[checker.CheckJob] = None
        self.fetch_job: Optional[FetchJob] = None
        self._fetch_lock = threading.RLock()
        self.my_ip: str = ""
        self._save_lock = threading.Lock()
        self._last_save = time.time()
        self._auto_refresh_stop = threading.Event()
        self._auto_refresh_due = self._initial_auto_refresh_due()
        self._auto_refresh_thread = threading.Thread(target=self._auto_refresh_loop, name="source-auto-refresh", daemon=True)
        self._auto_refresh_thread.start()
        self.geo.start()
        self.geo.apply_cached()
        self.rotator.start()
        self.detect_my_ip_async()

    # ---------- события ----------
    def emit(self, kind: str, **data) -> None:
        self.events.put(Event(kind, data))

    def _rotator_event(self, kind: str, **data) -> None:
        proxy = data.get("proxy")
        if kind in ("activated", "deactivated", "health"):
            try:
                self.history.append({
                    "type": kind,
                    "proxy": getattr(proxy, "address", ""),
                    "status": getattr(proxy, "status", ""),
                    "ok": data.get("ok"),
                    "detail": str(data.get("detail") or data.get("message") or "")[:240],
                })
            except Exception:
                pass
        self.emit(kind, **data)

    def _geo_updated(self, n: int) -> None:
        self.emit("geo", count=n)

    def detect_my_ip_async(self) -> None:
        def run():
            ip = checker.detect_my_ip(self.settings)
            self.my_ip = ip
            self.emit("myip", ip=ip)
        threading.Thread(target=run, daemon=True).start()

    # ---------- поиск ----------
    @property
    def fetching(self) -> bool:
        return bool(self.fetch_job and self.fetch_job.running)

    def fetch_sources(self, only: list | None = None) -> bool:
        src = only if only is not None else self.sources
        if not any(s.enabled for s in src):
            self.emit("log", message="Не включён ни один источник прокси")
            return False
        with self._fetch_lock:
            if self.fetch_job is not None and self.fetch_job.running:
                return False
            self.emit("fetch_start")
            job = FetchJob(src, self.store, self.settings, self._fetch_event)
            self.fetch_job = job
            job.start()
        return True

    def _auto_refresh_interval(self) -> float:
        minutes = int(self.settings.get("fetch.refresh_interval_min", 60) or 60)
        return max(15, min(1440, minutes)) * 60.0

    def _initial_auto_refresh_due(self) -> float | None:
        if not self.settings.get("fetch.auto_refresh", False):
            return None
        return time.monotonic() + self._auto_refresh_interval()

    def configure_auto_refresh(self) -> None:
        if self.settings.get("fetch.auto_refresh", False):
            self._auto_refresh_due = time.monotonic() + self._auto_refresh_interval()
            self.emit("log", message=f"Автообновление источников включено: каждые {int(self._auto_refresh_interval() // 60)} мин")
        else:
            self._auto_refresh_due = None
            self.emit("log", message="Автообновление источников выключено")

    def _auto_refresh_tick(self, now: float | None = None) -> bool:
        if not self.settings.get("fetch.auto_refresh", False):
            self._auto_refresh_due = None
            return False
        now = time.monotonic() if now is None else now
        if self._auto_refresh_due is None:
            self._auto_refresh_due = now + self._auto_refresh_interval()
            return False
        if now < self._auto_refresh_due or self.fetching:
            return False
        if not any(source.enabled for source in self.sources):
            self._auto_refresh_due = now + self._auto_refresh_interval()
            return False
        if self.fetch_sources():
            self.emit("log", message="Запущено плановое обновление списков прокси")
            self._auto_refresh_due = now + self._auto_refresh_interval()
            return True
        self._auto_refresh_due = now + 30.0
        return False

    def _auto_refresh_loop(self) -> None:
        while not self._auto_refresh_stop.wait(1.0):
            self._auto_refresh_tick()

    def _fetch_event(self, ev) -> None:
        if ev.kind == "source_done":
            self.emit("source_done", source=ev.source, found=ev.found, added=ev.added, error=ev.error)
        else:
            sources_mod.save_sources(self.settings, self.sources)
            self.store.save(force=True)
            self.emit("fetch_done", found=ev.found, added=ev.added, message=ev.message)

    def stop_fetch(self) -> None:
        if self.fetch_job:
            self.fetch_job.stop()

    # ---------- проверка ----------
    @property
    def checking(self) -> bool:
        return bool(self.check_job and self.check_job.running)

    def check(self, proxies: list[Proxy]) -> bool:
        if self.checking or not proxies:
            return False
        self.emit("check_start", total=len(proxies))
        self.check_job = checker.CheckJob(proxies, self.settings, self._check_event,
                                          my_ip=self.my_ip, geo=self.geo, store=self.store)
        self.check_job.start()
        return True

    def _check_event(self, ev) -> None:
        if ev.kind == "result" and ev.proxy is not None:
            p = ev.proxy
            try:
                self.history.append({
                    "type": "check", "proxy": p.address, "status": p.status,
                    "latency_ms": p.latency_ms, "speed_kbps": p.speed_kbps,
                    "anonymity": p.anonymity, "quality": p.quality_score(),
                    "error": (p.error or "")[:180],
                })
            except Exception:
                pass
        if ev.kind == "finished":
            self.store.touch()
            self.store.save(force=True)
            self.emit("check_done", done=ev.done, total=ev.total, alive=ev.alive, message=ev.message)
        else:
            self.emit(ev.kind, proxy=ev.proxy, done=ev.done, total=ev.total, alive=ev.alive)

    def stop_check(self) -> None:
        if self.check_job:
            self.check_job.stop()

    # ---------- переключение ----------
    def activate(self, p: Proxy) -> bool:
        return self.rotator.activate(p)

    def deactivate(self) -> bool:
        return self.rotator.deactivate()

    def _start_browser_bridge(self) -> bool:
        """Start the optional browser companion only when the user enabled it."""
        if not self.browser_proxy_enabled:
            return False
        ok, message = self.browser_bridge.start()
        self.emit("log" if ok else "error", message=message)
        return bool(ok)

    def _browser_bridge_status(self) -> dict:
        return {
            "enabled": bool(self.browser_proxy_enabled),
            "gateway_running": bool(self.gateway.running),
            "proxy_host": "127.0.0.1",
            "proxy_port": int(self.settings.get("gateway.port", 17890) or 17890),
        }

    def configure_browser_proxy(self, enabled: bool) -> bool:
        """Publish the desired state for the optional Chrome/Edge companion extension."""
        if enabled and not self.gateway.running:
            ok, message = self.gateway.start(self.rotator.active)
            if not ok:
                self.emit("error", message="Не удалось запустить локальный шлюз: " + message)
                return False
        if enabled and self.browser_bridge.server is None:
            ok, message = self.browser_bridge.start()
            if not ok:
                self.emit("error", message=message)
                return False
        self.browser_proxy_enabled = bool(enabled)
        message = (
            "Запрос на подключение браузеров передан Browser Bridge. "
            "Проверьте статус расширения в Chrome/Edge."
            if enabled else
            "Интеграция браузеров выключена; Browser Bridge освободит настройки прокси."
        )
        self.emit("log", message=message)
        return True

    def toggle_rotation(self, enabled: bool) -> None:
        self.rotator.set_rotation(enabled)
        self.settings.save()

    # ---------- обслуживание ----------
    def periodic_save(self, interval: float = 20.0) -> None:
        with self._save_lock:
            if time.time() - self._last_save >= interval:
                self._last_save = time.time()
                self.store.save()

    def shutdown(self) -> bool:
        """Stop background work; report failure if app-owned proxy settings cannot be restored."""
        self.last_shutdown_error = ""
        self.browser_proxy_enabled = False
        self._auto_refresh_stop.set()
        if self._auto_refresh_thread.is_alive():
            self._auto_refresh_thread.join(timeout=2.0)
        self.stop_check()
        self.stop_fetch()
        self.rotator.stop()
        self.geo.stop()
        if self.check_job:
            self.check_job.join(1.0)
        if self.fetch_job:
            self.fetch_job.join(1.0)
        self.rotator.join(1.0)
        self.geo.join(1.0)

        restore_ok = True
        try:
            if self.rotator.active is not None:
                restore_ok = bool(self.rotator.deactivate())
            elif self.system_proxy.applied_state is not None or self.system_proxy.backup_path.exists():
                restore_ok, message = self.system_proxy.disable()
                if not restore_ok:
                    self.last_shutdown_error = message
        except Exception as exc:
            restore_ok = False
            self.last_shutdown_error = str(exc)

        if not restore_ok:
            if not self.last_shutdown_error:
                self.last_shutdown_error = (
                    "Не удалось подтвердить восстановление системного прокси Windows. "
                    "Приложение не будет закрыто, чтобы не оставить шлюз в неизвестном состоянии."
                )
            self.emit("shutdown_error", message=self.last_shutdown_error)
        else:
            try:
                self.gateway.stop()
                self.browser_bridge.stop()
            except Exception as exc:
                self.emit("log", message=f"Не удалось штатно остановить локальный шлюз: {exc}")

        self.store.save(force=True)
        self.settings.save()
        self.geo.save()
        self.history.flush()
        return restore_ok

    # ---------- утилиты ----------
    def best_proxy(self) -> Optional[Proxy]:
        alive = [p for p in self.store.all() if p.status == ALIVE]
        alive.sort(key=lambda p: p.quality(), reverse=True)
        return alive[0] if alive else None
