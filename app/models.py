"""Модель данных прокси-сервера."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field, asdict
from typing import Optional

SCHEMES = ("http", "https", "socks4", "socks5")

# Статусы
UNKNOWN = "unknown"
CHECKING = "checking"
ALIVE = "alive"
DEAD = "dead"

# Уровни анонимности
ANON_UNKNOWN = "unknown"
ANON_TRANSPARENT = "transparent"
ANON_ANONYMOUS = "anonymous"
ANON_ELITE = "elite"

ANON_RU = {
    ANON_UNKNOWN: "—",
    ANON_TRANSPARENT: "Прозрачный",
    ANON_ANONYMOUS: "Анонимный",
    ANON_ELITE: "Элитный",
}
ANON_RANK = {ANON_UNKNOWN: 0, ANON_TRANSPARENT: 1, ANON_ANONYMOUS: 2, ANON_ELITE: 3}

STATUS_RU = {
    UNKNOWN: "Не проверен",
    CHECKING: "Проверка…",
    ALIVE: "Работает",
    DEAD: "Не работает",
}

_LINE_RE = re.compile(
    r"^\s*(?:(?P<scheme>https?|socks4a?|socks5h?)://)?"
    r"(?:(?P<user>[^\s:@/]+):(?P<pass>[^\s@/]*)@)?"
    r"(?P<host>\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+):(?P<port>\d{1,5})"
    r"(?:[:\s]+(?P<user2>[^\s:@/]+):(?P<pass2>[^\s@/]+))?\s*$"
)
_FIND_RE = re.compile(
    r"(?:(?P<scheme>https?|socks4a?|socks5h?)://)?"
    r"(?:(?P<user>[^\s:@/]+):(?P<pass>[^\s@/]*)@)?"
    r"\b(?P<host>(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}):(?P<port>\d{2,5})\b"
)

_SPYS_ROW_RE = re.compile(
    r"^\s*(?P<host>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})"
    r"\s+(?P<country>[A-Z]{2})-(?P<anon>[NAH])(?:-(?P<ssl>S))?!?"
    r"(?:\s+(?P<google>[+-]))?\s*$"
)



def normalize_scheme(scheme: Optional[str]) -> str:
    if not scheme:
        return "http"
    scheme = scheme.lower().strip()
    if scheme in ("socks4a",):
        return "socks4"
    if scheme in ("socks5h",):
        return "socks5"
    if scheme in SCHEMES:
        return scheme
    return "http"


def parse_line(line: str) -> Optional["Proxy"]:
    """Разбирает строку вида `1.2.3.4:8080`, `socks5://user:pass@host:1080`."""
    m = _LINE_RE.match(line.strip().strip(",;"))
    if not m:
        return None
    port = int(m.group("port"))
    if not (0 < port < 65536):
        return None
    host = m.group("host").strip("[]")
    return Proxy(
        host=host,
        port=port,
        scheme=normalize_scheme(m.group("scheme")),
        username=m.group("user") or m.group("user2") or "",
        password=m.group("pass") or m.group("pass2") or "",
    )


def parse_text(text: str, default_scheme: str = "http", loose: bool = True) -> list["Proxy"]:
    """Достаёт все прокси из произвольного текста/списка."""
    out: list[Proxy] = []
    effective_scheme = normalize_scheme(default_scheme)
    header = text[:2000].lower()
    if effective_scheme == "http" and ("socks proxy=" in header or "spys.me/socks.txt" in header):
        effective_scheme = "socks5"

    for raw in text.replace("\r", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        spys = _SPYS_ROW_RE.match(line)
        if spys:
            host = spys.group("host")
            octets = host.split(".")
            port = int(spys.group("port"))
            if all(0 <= int(part) <= 255 for part in octets) and 1 <= port <= 65535:
                p = Proxy(host=host, port=port, scheme=effective_scheme)
                p.country = spys.group("country")
                p.anonymity = {
                    "N": ANON_TRANSPARENT,
                    "A": ANON_ANONYMOUS,
                    "H": ANON_ELITE,
                }[spys.group("anon")]
                p.https_ok = bool(spys.group("ssl"))
                out.append(p)
            continue

        p = parse_line(line)
        if p is None and loose:
            m = _FIND_RE.search(line)
            if m:
                port = int(m.group("port"))
                if 0 < port < 65536:
                    p = Proxy(
                        host=m.group("host"),
                        port=port,
                        scheme=normalize_scheme(m.group("scheme")),
                        username=m.group("user") or "",
                        password=m.group("pass") or "",
                    )
        if p is not None:
            if not m_scheme_explicit(line):
                p.scheme = effective_scheme
            out.append(p)
    return out


def m_scheme_explicit(line: str) -> bool:
    return "://" in line.split("@")[-1] or "://" in line


@dataclass
class Proxy:
    host: str
    port: int
    scheme: str = "http"
    username: str = ""
    password: str = ""

    status: str = UNKNOWN
    latency_ms: Optional[int] = None
    anonymity: str = ANON_UNKNOWN
    https_ok: bool = False
    post_ok: bool = False
    speed_kbps: Optional[float] = None
    exit_ip: str = ""
    country: str = ""
    country_name: str = ""
    city: str = ""
    isp: str = ""
    source: str = ""
    error: str = ""
    favorite: bool = False
    added: float = field(default_factory=time.time)
    last_check: float = 0.0
    checks: int = 0
    fails: int = 0
    successes: int = 0
    manual: bool = False

    # ---------- служебное ----------
    @property
    def key(self) -> str:
        return f"{self.host.lower()}:{self.port}"

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def is_socks(self) -> bool:
        return self.scheme in ("socks4", "socks5")

    @property
    def scheme_ru(self) -> str:
        return {"http": "HTTP", "https": "HTTPS", "socks4": "SOCKS4", "socks5": "SOCKS5"}.get(
            self.scheme, self.scheme.upper()
        )

    @property
    def alive(self) -> bool:
        return self.status == ALIVE

    @property
    def needs_auth(self) -> bool:
        return bool(self.username)

    def url(self, for_https: bool = False) -> str:
        auth = f"{self.username}:{self.password}@" if self.username else ""
        scheme = self.scheme
        if scheme == "https" and not for_https:
            scheme = "https"
        return f"{scheme}://{auth}{self.host}:{self.port}"

    def display_url(self) -> str:
        auth = f"{self.username}:{self.password}@" if self.username else ""
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    def success_rate(self) -> float:
        return self.successes / self.checks if self.checks else 0.0

    def reliability(self) -> float:
        """Сглаженная надёжность 0..1 с нейтральным априорным опытом Beta(2, 2).

        В отличие от простой доли успехов, оценка учитывает объём выборки:
        один успешный тест не приравнивается к десяткам стабильных проверок.
        """
        checks = max(0, int(self.checks or 0))
        successes = max(0, int(self.successes or 0))
        if checks == 0:
            checks = successes + max(0, int(self.fails or 0))
        successes = min(successes, checks)
        return (successes + 2.0) / (checks + 4.0)

    def quality_score(self) -> int:
        """Понятная оценка 0..100: скорость, задержка, стабильность и анонимность."""
        if not self.alive:
            return 0
        latency = self.latency_ms if self.latency_ms is not None else 5000
        if latency <= 100:
            latency_score = 35
        elif latency <= 200:
            latency_score = 32
        elif latency <= 500:
            latency_score = 26
        elif latency <= 1000:
            latency_score = 19
        elif latency <= 2000:
            latency_score = 11
        else:
            latency_score = 3
        speed = max(0.0, float(self.speed_kbps or 0))
        speed_score = min(20.0, 20.0 * (speed / (speed + 500.0))) if speed else 10.0
        stability_score = 25.0 * self.reliability()
        anonymity_score = {ANON_ELITE: 12, ANON_ANONYMOUS: 8,
                           ANON_TRANSPARENT: 2}.get(self.anonymity, 0)
        return max(0, min(100, round(latency_score + speed_score + stability_score
                                     + anonymity_score + (8 if self.https_ok else 0)
                                     + (2 if self.post_ok else 0))))

    def quality(self) -> float:
        """Совместимость со старым сортировщиком: нормированный балл 0..100."""
        return float(self.quality_score()) if self.alive else -1.0

    # ---------- сериализация ----------
    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Proxy":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        obj = cls(host=d.get("host", ""), port=int(d.get("port", 0)))
        for k, v in d.items():
            if k in known:
                setattr(obj, k, v)
        obj.host = str(obj.host or "").strip("[]")
        obj.port = int(obj.port or 0)
        obj.scheme = normalize_scheme(obj.scheme)
        for name in ("checks", "fails", "successes"):
            try:
                setattr(obj, name, max(0, int(getattr(obj, name) or 0)))
            except (TypeError, ValueError):
                setattr(obj, name, 0)
        for name in ("latency_ms", "speed_kbps"):
            value = getattr(obj, name)
            try:
                if value is None:
                    normalized = None
                elif name == "latency_ms":
                    normalized = max(0, int(float(value)))
                else:
                    normalized = max(0.0, float(value))
                setattr(obj, name, normalized)
            except (TypeError, ValueError, OverflowError):
                setattr(obj, name, None)
        for name in ("added", "last_check"):
            try:
                setattr(obj, name, float(getattr(obj, name) or 0))
            except (TypeError, ValueError):
                setattr(obj, name, 0.0)
        if obj.status == CHECKING:
            obj.status = UNKNOWN
        return obj

    def merge_from(self, other: "Proxy") -> None:
        """Объединяет данные при повторном обнаружении того же адреса."""
        if other.username and not self.username:
            self.username, self.password = other.username, other.password
        if other.scheme != "http" and self.status != ALIVE:
            self.scheme = other.scheme
        if other.source and other.source not in (self.source or ""):
            self.source = (self.source + ", " + other.source).strip(", ")[:120]
        if other.manual:
            self.manual = True
