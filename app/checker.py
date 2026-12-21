"""Движок проверки прокси: жив/мёртв, задержка, тип, анонимность, HTTPS, POST, скорость.

Схема (как у Proxy Switcher, но адаптировано под бесплатные списки):
  1. Быстрый тест живости через лёгкую цель (204 No Content) — отсекает 90–98 % мусора.
  2. Только для выживших: определение анонимности (judge), HTTPS-туннеля (CONNECT+TLS),
     поддержки POST и, опционально, скорости.
  3. Гео-данные добираются отдельным пакетным запросом (см. geo.py).
"""
from __future__ import annotations

import queue
import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlsplit

from . import httpclient
from .models import (ALIVE, ANON_ANONYMOUS, ANON_ELITE, ANON_TRANSPARENT, ANON_UNKNOWN,
                     CHECKING, DEAD, Proxy)

LEAK_HEADERS = (
    "x-forwarded-for", "http_x_forwarded_for", "x-real-ip", "http_x_real_ip",
    "client-ip", "http_client_ip", "forwarded", "http_forwarded",
    "x-forwarded", "forwarded-for", "x-client-ip", "x-originating-ip",
)
PROXY_HEADERS = LEAK_HEADERS + (
    "via", "http_via", "proxy-connection", "http_proxy_connection",
    "x-proxy-id", "x-bluecoat-via", "x-cache", "x-cache-lookup", "surrogate-capability",
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class CheckEvent:
    kind: str                       # start | result | finished
    proxy: Optional[Proxy] = None
    done: int = 0
    total: int = 0
    alive: int = 0
    message: str = ""


def detect_my_ip(settings, timeout: float = 8.0) -> str:
    """Наш реальный IP — нужен, чтобы понять, «палит» ли прокси адрес."""
    for url in settings.get("targets.myip_urls", ["https://api.ipify.org"]):
        try:
            r = httpclient.fetch(None, url, timeout=timeout, max_bytes=4096)
            if r.ok:
                m = _IP_RE.search(r.text)
                if m:
                    return m.group(0)
        except Exception:
            continue
    return ""


def parse_judge(body: str) -> dict:
    """Понимает httpbin, cloudflare trace, ipify, ip-api и «azenv»-подобные ответы."""
    info: dict = {"ip": "", "headers": {}, "country": "", "city": "", "isp": ""}
    text = body.strip()
    if not text:
        return info
    if text.startswith("{"):
        try:
            data = __import__("json").loads(text)
        except ValueError:
            data = {}
        if isinstance(data, dict):
            hdrs = data.get("headers")
            if isinstance(hdrs, dict):
                info["headers"] = {str(k).lower(): str(v) for k, v in hdrs.items()}
            info["ip"] = str(data.get("origin") or data.get("ip") or data.get("query") or "").split(",")[0].strip()
            info["country"] = str(data.get("countryCode") or data.get("country_code") or "").upper()
            info["city"] = str(data.get("city") or "")
            info["isp"] = str(data.get("isp") or data.get("org") or "")
            return info
    if "ip=" in text and ("\n" in text or "=" in text):
        for line in text.splitlines():
            k, _, v = line.partition("=")
            k = k.strip().lower()
            if k == "ip":
                info["ip"] = v.strip()
            elif k == "loc":
                info["country"] = v.strip().upper()
        if info["ip"]:
            return info
    # azenv / произвольный дамп заголовков
    for line in text.splitlines():
        m = re.match(r"^\s*(?:HTTP_)?([A-Z0-9_\-]{3,})\s*[:=]\s*(.+?)\s*$", line)
        if m:
            info["headers"][m.group(1).lower().replace("_", "-")] = m.group(2)
    m = _IP_RE.search(text)
    if m:
        info["ip"] = m.group(0)
    return info


def analyze_anonymity(echo_headers: dict, my_ip: str, exit_ip: str) -> str:
    if my_ip and exit_ip and exit_ip == my_ip:
        return ANON_TRANSPARENT
    if not echo_headers:
        return ANON_UNKNOWN
    echo_headers = {str(k).lower().replace("_", "-"): str(v) for k, v in echo_headers.items()}
    joined = " ".join(f"{k}: {v}" for k, v in echo_headers.items()).lower()
    if my_ip and my_ip.lower() in joined:
        return ANON_TRANSPARENT
    for h in LEAK_HEADERS:
        val = echo_headers.get(h, "")
        if val and _IP_RE.search(val):
            return ANON_ANONYMOUS
    for h in PROXY_HEADERS:
        if echo_headers.get(h):
            return ANON_ANONYMOUS
    return ANON_ELITE


class _Judges:
    """Выбор judge-сервиса с автоматическим обходом недоступных/лимитных."""

    def __init__(self, urls: list[str]):
        self.urls = list(urls) or ["http://httpbin.org/get"]
        self.lock = threading.Lock()
        self.fails = {u: 0 for u in self.urls}
        self.cooldown: dict[str, float] = {}
        self.rr = 0

    HEADER_JUDGES = ("httpbin", "postman-echo", "azenv", "httpheader", "headers")

    def pick(self) -> list[str]:
        """Сначала — сервисы, показывающие заголовки (по очереди, чтобы не упереться в лимит)."""
        now = time.time()
        with self.lock:
            ready = [u for u in self.urls if self.cooldown.get(u, 0) < now]
            if not ready:
                ready = list(self.urls)
            self.rr += 1
            head = [u for u in ready if any(k in u for k in self.HEADER_JUDGES)]
            tail = [u for u in ready if u not in head]
            if head:
                first = head[self.rr % len(head)]
                return [first] + [u for u in head if u != first] + tail
            return ready

    def report(self, url: str, ok: bool) -> None:
        with self.lock:
            if ok:
                self.fails[url] = 0
                self.cooldown.pop(url, None)
            else:
                self.fails[url] = self.fails.get(url, 0) + 1
                if self.fails[url] >= 3:
                    self.cooldown[url] = time.time() + 45


class CheckJob:
    def __init__(self, proxies: list[Proxy], settings, on_event: Callable[[CheckEvent], None],
                 my_ip: str = "", geo=None, store=None):
        self.settings = settings
        self.on_event = on_event
        self.my_ip = my_ip
        self.geo = geo
        self.store = store
        self.proxies = list(proxies)
        self.total = len(self.proxies)
        self.done = 0
        self.alive = 0
        self.running = False
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._q: queue.Queue = queue.Queue()
        self._judges = _Judges(settings.get("targets.judges", []))
        self._threads: list[threading.Thread] = []
        self._waiter_thread: Optional[threading.Thread] = None
        self.started_at = 0.0

    # ---------- управление ----------
    def start(self) -> None:
        for p in self.proxies:
            self._q.put(p)
        self.running = True
        self.started_at = time.time()
        # Ограничиваем число потоков: слишком большая параллельность перегружает сеть и ОС.
        try:
            requested_workers = int(self.settings.get("checker.workers", 8))
        except (TypeError, ValueError):
            requested_workers = 8
        n = max(1, min(12, requested_workers, max(1, self.total)))
        for i in range(n):
            t = threading.Thread(target=self._worker, name=f"chk{i}", daemon=True)
            t.start()
            self._threads.append(t)
        self._waiter_thread = threading.Thread(target=self._waiter, name="checker-waiter", daemon=True)
        self._waiter_thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._q.mutex:
            self._q.queue.clear()

    def join(self, timeout: float = 1.0) -> None:
        deadline = time.monotonic() + max(0.0, timeout)
        for thread in self._threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if self._waiter_thread is not None:
            self._waiter_thread.join(timeout=max(0.0, deadline - time.monotonic()))

    def _emit(self, event: CheckEvent) -> None:
        # Ошибка UI/обработчика события не должна убивать рабочий поток.
        try:
            self.on_event(event)
        except Exception:
            pass

    def _waiter(self) -> None:
        for t in self._threads:
            t.join()
        self.running = False
        with self._lock:
            for p in self.proxies:
                if p.status == CHECKING:
                    p.status = DEAD if p.fails else "unknown"
        self._emit(CheckEvent("finished", done=self.done, total=self.total, alive=self.alive,
                                 message="Остановлено" if self._stop.is_set() else "Проверка завершена"))

    # ---------- воркер ----------
    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                p = self._q.get_nowait()
            except queue.Empty:
                return
            previous = p.status
            p.status = CHECKING
            try:
                self._check_one(p, previous)
            except Exception as e:  # страховка: один прокси не должен ронять поток
                p.status = DEAD
                p.error = f"{type(e).__name__}: {e}"
                p.fails += 1
            with self._lock:
                self.done += 1
                if p.status == ALIVE:
                    self.alive += 1
                done, alive = self.done, self.alive
            self._emit(CheckEvent("result", p, done, self.total, alive))

    # ---------- сам тест ----------
    def _check_one(self, p: Proxy, previous: str = "") -> None:
        cfg = self.settings.section("checker")
        tgt = self.settings.section("targets")
        timeout = max(1.0, int(cfg.get("timeout_ms", 10000)) / 1000)
        verify = bool(cfg.get("verify_tls", True))
        was_alive = previous == ALIVE or p.successes > 0
        p.checks += 1
        p.last_check = time.time()
        p.error = ""

        # --- 1. живость + задержка ---
        order = [p.scheme]
        if cfg.get("auto_detect_type", True):
            for s in ("http", "socks5", "socks4", "https"):
                if s not in order:
                    order.append(s)
        ok = False
        attempts = 1 + (int(cfg.get("retries", 1)) if was_alive else 0)
        for scheme in order:
            if self._stop.is_set():
                break
            p.scheme = scheme
            for attempt in range(attempts):
                r = httpclient.fetch(p, tgt.get("http_url"), timeout=timeout,
                                     max_redirects=int(cfg.get("max_redirects", 3)),
                                     max_bytes=8192, verify_tls=verify)
                if r.status in (200, 204) or (r.ok and r.status):
                    p.latency_ms = r.elapsed_ms
                    ok = True
                    break
                p.error = r.error or f"HTTP {r.status}"
                if r.status in (407,):
                    p.error = "Требуется авторизация (407)"
                    break
            if ok:
                break
            if not cfg.get("auto_detect_type", True):
                break

        if not ok:
            p.status = DEAD
            p.fails += 1
            p.latency_ms = None
            p.https_ok = False
            p.anonymity = ANON_UNKNOWN
            return

        p.status = ALIVE
        p.successes += 1
        p.fails = 0

        # --- 2. HTTPS (CONNECT + TLS) ---
        if cfg.get("check_https", True) and not self._stop.is_set():
            https_url = tgt.get("https_url", "https://cp.cloudflare.com/generate_204")
            sp = urlsplit(https_url)
            good, err, _ms = httpclient.probe_connect(
                p, sp.hostname or "", sp.port or 443, timeout, verify)
            p.https_ok = good
            if not good and not p.error:
                p.error = "HTTPS: " + err[:60]

        # --- 3. анонимность / внешний IP / гео ---
        if cfg.get("check_anonymity", True) and not self._stop.is_set():
            for judge in self._judges.pick():
                r = httpclient.fetch(p, judge, timeout=timeout, max_bytes=64 * 1024,
                                     max_redirects=2, verify_tls=verify)
                if r.ok and r.body:
                    info = parse_judge(r.text)
                    self._judges.report(judge, bool(info["ip"] or info["headers"]))
                    if info["ip"]:
                        p.exit_ip = info["ip"]
                    if info["country"]:
                        p.country = info["country"]
                    if info["city"]:
                        p.city = info["city"]
                    if info["isp"]:
                        p.isp = info["isp"][:60]
                    if info["headers"]:
                        p.anonymity = analyze_anonymity(info["headers"], self.my_ip, p.exit_ip)
                    elif p.exit_ip and self.my_ip:
                        p.anonymity = (ANON_TRANSPARENT if p.exit_ip == self.my_ip else ANON_ANONYMOUS)
                    if info["headers"] or p.anonymity != ANON_UNKNOWN:
                        break
                else:
                    self._judges.report(judge, False)

        # --- 4. POST ---
        if cfg.get("check_post", False) and not self._stop.is_set():
            r = httpclient.fetch(p, tgt.get("post_url", "http://httpbin.org/post"), method="POST",
                                 body=b"ps_ng_test=1", timeout=timeout, max_bytes=32 * 1024,
                                 verify_tls=verify)
            p.post_ok = bool(r.ok)

        # --- 5. скорость ---
        if cfg.get("measure_speed", False) and not self._stop.is_set():
            need = int(tgt.get("speed_bytes", 200000))
            r = httpclient.fetch(p, tgt.get("speed_url"), timeout=max(timeout, 20.0),
                                 max_bytes=need + 4096, verify_tls=verify)
            if r.ok and r.body and r.elapsed_ms > 0:
                p.speed_kbps = round(len(r.body) / 1024 / (r.elapsed_ms / 1000), 1)

        # --- 6. гео в фоновую очередь ---
        if self.geo is not None and not p.country:
            self.geo.enqueue(p.exit_ip or p.host)


def check_single_sync(p: Proxy, settings, my_ip: str = "", geo=None) -> Proxy:
    """Синхронная проверка одного прокси (для CLI и кнопки «Проверить»)."""
    job = CheckJob([p], settings, lambda ev: None, my_ip=my_ip, geo=geo)
    job._check_one(p, p.status)
    return p
