"""Хранилище прокси: дедупликация, фильтры, импорт/экспорт, автосохранение."""
from __future__ import annotations

import csv
import io
import json
import threading
import time
from pathlib import Path
from typing import Callable, Iterable

from .config import atomic_write_json, data_dir
from .models import (ALIVE, ANON_ELITE, ANON_RANK, DEAD, Proxy, parse_text)


class ProxyStore:
    def __init__(self, path: Path | None = None):
        self.path = path or (data_dir() / "proxies.json")
        self.lock = threading.RLock()
        self._items: dict[str, Proxy] = {}
        self._dirty = False
        self.load()

    # ---------- доступ ----------
    def all(self) -> list[Proxy]:
        with self.lock:
            return list(self._items.values())

    def get(self, key: str) -> Proxy | None:
        with self.lock:
            return self._items.get(key)

    def __len__(self) -> int:
        with self.lock:
            return len(self._items)

    def alive(self) -> list[Proxy]:
        with self.lock:
            return [p for p in self._items.values() if p.status == ALIVE]

    def counts(self) -> dict:
        with self.lock:
            c = {"all": len(self._items), "alive": 0, "dead": 0, "unknown": 0,
                 "elite": 0, "fast": 0, "favorites": 0,
                 "http": 0, "socks4": 0, "socks5": 0}
            for p in self._items.values():
                if p.status == ALIVE:
                    c["alive"] += 1
                    if p.anonymity == ANON_ELITE:
                        c["elite"] += 1
                    if p.latency_ms is not None and p.latency_ms < 500:
                        c["fast"] += 1
                    if p.scheme in ("http", "https"):
                        c["http"] += 1
                    else:
                        c[p.scheme] = c.get(p.scheme, 0) + 1
                elif p.status == DEAD:
                    c["dead"] += 1
                else:
                    c["unknown"] += 1
                if p.favorite:
                    c["favorites"] += 1
            return c

    # ---------- изменение ----------
    def add_many(self, proxies: Iterable[Proxy], mark_dirty: bool = True) -> int:
        added = 0
        with self.lock:
            for p in proxies:
                if not p.host or not p.port:
                    continue
                existing = self._items.get(p.key)
                if existing is None:
                    self._items[p.key] = p
                    added += 1
                else:
                    existing.merge_from(p)
            if added and mark_dirty:
                self._dirty = True
        return added

    def upsert(self, proxy: Proxy) -> None:
        with self.lock:
            self._items[proxy.key] = proxy
            self._dirty = True

    def touch(self) -> None:
        with self.lock:
            self._dirty = True

    def remove(self, keys: Iterable[str]) -> int:
        n = 0
        with self.lock:
            for k in keys:
                if self._items.pop(k, None) is not None:
                    n += 1
            if n:
                self._dirty = True
        return n

    def remove_where(self, predicate: Callable[[Proxy], bool]) -> int:
        with self.lock:
            keys = [k for k, p in self._items.items() if predicate(p)]
        return self.remove(keys)

    def clear(self) -> None:
        with self.lock:
            self._items.clear()
            self._dirty = True

    # ---------- сохранение ----------
    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text("utf-8"))
            items = raw.get("proxies", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            with self.lock:
                for d in items:
                    try:
                        p = Proxy.from_dict(d)
                        if p.host and 0 < p.port < 65536:
                            self._items[p.key] = p
                    except Exception:
                        continue
        except Exception:
            try:
                backup = self.path.with_name(self.path.name + f".broken-{int(time.time())}")
                self.path.replace(backup)
            except OSError:
                pass

    def save(self, force: bool = False) -> bool:
        # Держим lock до атомарной записи: иначе параллельное изменение могло бы
        # попасть между снимком и сбросом _dirty и потеряться до следующего сохранения.
        with self.lock:
            if not (self._dirty or force):
                return False
            payload = {"saved": time.time(), "proxies": [p.to_dict() for p in self._items.values()]}
            atomic_write_json(self.path, payload)
            self._dirty = False
            return True

    # ---------- импорт / экспорт ----------
    def import_text(self, text: str, source: str = "Импорт", scheme: str = "http",
                    manual: bool = False) -> int:
        items = parse_text(text, default_scheme=scheme)
        for p in items:
            p.source = source
            p.manual = manual
        return self.add_many(items)

    def export(self, proxies: list[Proxy], fmt: str = "txt") -> str:
        if fmt == "txt":
            return "\n".join(p.address for p in proxies)
        if fmt == "url":
            return "\n".join(p.display_url() for p in proxies)
        if fmt == "json":
            return json.dumps([p.to_dict() for p in proxies], ensure_ascii=False, indent=2)
        if fmt == "csv":
            buf = io.StringIO()
            cols = ["host", "port", "scheme", "status", "latency_ms", "anonymity",
                    "https_ok", "post_ok", "country", "city", "isp", "exit_ip",
                    "username", "password", "source", "last_check"]
            w = csv.writer(buf, delimiter=";")
            w.writerow(cols)
            for p in proxies:
                w.writerow([getattr(p, c) for c in cols])
            return buf.getvalue()
        raise ValueError(fmt)


# ---------- фильтры (используются и UI, и авто-ротацией) ----------
def filter_proxies(proxies: list[Proxy], folder: str = "all", query: str = "",
                   max_latency: int | None = None, min_anon: str = "",
                   scheme: str = "", country: str = "", hide_dead: bool = False) -> list[Proxy]:
    q = query.strip().lower()
    out = []
    for p in proxies:
        if folder == "alive" and p.status != ALIVE:
            continue
        if folder == "dead" and p.status != DEAD:
            continue
        if folder == "unknown" and p.status not in ("unknown", "checking"):
            continue
        if folder == "elite" and not (p.status == ALIVE and p.anonymity == ANON_ELITE):
            continue
        if folder == "fast" and not (p.status == ALIVE and p.latency_ms is not None and p.latency_ms < 500):
            continue
        if folder == "favorites" and not p.favorite:
            continue
        if folder == "https" and not (p.status == ALIVE and p.https_ok):
            continue
        if folder in ("http", "socks4", "socks5"):
            if folder == "http" and p.scheme not in ("http", "https"):
                continue
            if folder in ("socks4", "socks5") and p.scheme != folder:
                continue
        if folder == "manual" and not p.manual:
            continue
        if hide_dead and p.status == DEAD:
            continue
        if scheme and p.scheme != scheme:
            continue
        if country and p.country.upper() != country.upper():
            continue
        if min_anon and ANON_RANK.get(p.anonymity, 0) < ANON_RANK.get(min_anon, 0):
            continue
        if max_latency and (p.latency_ms is None or p.latency_ms > max_latency):
            continue
        if q:
            hay = f"{p.host}:{p.port} {p.country} {p.country_name} {p.city} {p.isp} {p.source} {p.exit_ip}".lower()
            if q not in hay:
                continue
        out.append(p)
    return out
