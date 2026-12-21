"""Ограниченный по размеру журнал проверок и переключений."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from .config import data_dir


class EventHistory:
    """Append-only JSONL журнал с ограничением размера и безопасным чтением."""

    def __init__(self, path: Path | None = None, max_bytes: int = 2 * 1024 * 1024):
        self.path = path or (data_dir() / "history.jsonl")
        self.max_bytes = max(256 * 1024, int(max_bytes))
        self.lock = threading.RLock()
        self._pending: list[bytes] = []

    def append(self, event: dict) -> None:
        row = dict(event)
        row.setdefault("ts", time.time())
        encoded = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self.lock:
            self._pending.append(encoded)
            # Массовые проверки дают тысячи событий: записываем их блоками, не делая
            # отдельный flush на каждый прокси.
            if len(self._pending) >= 32:
                self._flush_locked()

    def _flush_locked(self) -> None:
        if not self._pending:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = b"".join(self._pending)
            with self.path.open("ab") as fh:
                fh.write(payload)
                fh.flush()
            self._pending.clear()
            if self.path.stat().st_size > self.max_bytes:
                raw = self.path.read_bytes()
                tail = raw[-(self.max_bytes // 2):]
                first_nl = tail.find(b"\n")
                if first_nl >= 0:
                    tail = tail[first_nl + 1:]
                tmp = self.path.with_suffix(".jsonl.tmp")
                with tmp.open("wb") as fh:
                    fh.write(tail)
                    fh.flush()
                tmp.replace(self.path)
        except OSError:
            # Ошибка журнала не должна останавливать проверку или переключение.
            pass

    def flush(self) -> None:
        with self.lock:
            self._flush_locked()

    def recent(self, limit: int = 200) -> list[dict]:
        limit = max(1, min(2000, int(limit)))
        with self.lock:
            self._flush_locked()
            try:
                lines = self.path.read_text("utf-8", errors="replace").splitlines()[-limit:]
            except OSError:
                return []
        rows = []
        for line in lines:
            try:
                value = json.loads(line)
                if isinstance(value, dict):
                    rows.append(value)
            except (ValueError, TypeError):
                continue
        return rows
