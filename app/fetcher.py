"""Загрузка списков прокси из сети (параллельно, с отменой и отчётом)."""
from __future__ import annotations

import queue
import threading
import time
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Callable, Optional

from .models import Proxy
from .sources import Source, parse_source_payload

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


def _bounded_decompress(data: bytes, wbits: int, max_bytes: int) -> bytes:
    """Распаковывает поток, не позволяя ответу занять больше max_bytes."""
    decoder = zlib.decompressobj(wbits)
    out = decoder.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or decoder.unconsumed_tail:
        raise ValueError(f"Распакованный ответ превышает лимит {max_bytes} байт")
    tail = decoder.flush(max_bytes + 1 - len(out))
    out += tail
    if len(out) > max_bytes:
        raise ValueError(f"Распакованный ответ превышает лимит {max_bytes} байт")
    if not decoder.eof:
        raise ValueError("Повреждённый или неполный сжатый ответ")
    return out


def http_get(url: str, timeout: float = 20.0, max_bytes: int = 12 * 1024 * 1024) -> bytes:
    """GET напрямую; ограничивает размер тела до и после gzip/deflate."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("Источник должен иметь HTTP- или HTTPS-адрес")
    if max_bytes < 1:
        raise ValueError("Лимит ответа должен быть положительным")
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    })
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        enc = (resp.headers.get("Content-Encoding") or "").strip().lower()
    if len(data) > max_bytes:
        raise ValueError(f"Сетевой ответ превышает лимит {max_bytes} байт")
    if enc == "gzip":
        data = _bounded_decompress(data, 16 + zlib.MAX_WBITS, max_bytes)
    elif enc == "deflate":
        try:
            data = _bounded_decompress(data, zlib.MAX_WBITS, max_bytes)
        except zlib.error:
            data = _bounded_decompress(data, -zlib.MAX_WBITS, max_bytes)
    elif enc not in ("", "identity"):
        raise ValueError(f"Неподдерживаемое сжатие ответа: {enc}")
    if len(data) > max_bytes:
        raise ValueError(f"Ответ превышает лимит {max_bytes} байт")
    return data


@dataclass
class FetchEvent:
    kind: str                  # source_done | finished | log
    source: Optional[Source] = None
    found: int = 0
    added: int = 0
    error: str = ""
    message: str = ""


class FetchJob:
    """Фоновая загрузка всех включённых источников."""

    def __init__(self, sources: list[Source], store, settings,
                 on_event: Callable[[FetchEvent], None], threads: int = 8):
        self.sources = [s for s in sources if s.enabled]
        self.store = store
        self.settings = settings
        self.on_event = on_event
        self.threads = threads
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.total_found = 0
        self.total_added = 0
        self.running = False

    def start(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._run, name="fetch", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def join(self, timeout: float = 1.0) -> None:
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))

    def _run(self) -> None:
        timeout = float(self.settings.get("fetch.timeout_sec", 20))
        limit = int(self.settings.get("fetch.limit_per_source", 4000))
        q: queue.Queue = queue.Queue()
        for s in self.sources:
            q.put(s)
        lock = threading.Lock()

        def worker():
            while not self._stop.is_set():
                try:
                    src: Source = q.get_nowait()
                except queue.Empty:
                    return
                t0 = time.time()
                try:
                    raw = http_get(src.url, timeout=timeout)
                    text = raw.decode("utf-8", "replace")
                    items = parse_source_payload(text, src.kind, src.name, limit)
                    added = self.store.add_many(items)
                    src.last_count = len(items)
                    src.last_status = "OK"
                    src.last_fetch = time.time()
                    with lock:
                        self.total_found += len(items)
                        self.total_added += added
                    self.on_event(FetchEvent("source_done", src, len(items), added))
                except Exception as e:
                    src.last_status = f"Ошибка: {type(e).__name__}"
                    src.last_fetch = time.time()
                    self.on_event(FetchEvent("source_done", src, 0, 0,
                                             error=f"{type(e).__name__}: {e}"))
                finally:
                    _ = time.time() - t0

        workers = [threading.Thread(target=worker, daemon=True)
                   for _ in range(min(self.threads, max(1, len(self.sources))))]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.running = False
        self.on_event(FetchEvent("finished", found=self.total_found, added=self.total_added,
                                 message="Отменено" if self._stop.is_set() else "Готово"))
