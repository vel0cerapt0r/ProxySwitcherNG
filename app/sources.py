"""Источники бесплатных прокси-листов (публичные, без ключей и регистрации).

Пользователь может отключать их, добавлять свои URL и удалять встроенные
(аналог «своих списков» в Proxy Switcher PRO).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from typing import Optional

from .models import Proxy, normalize_scheme, parse_text


@dataclass
class Source:
    id: str
    name: str
    url: str
    kind: str = "http"      # http | https | socks4 | socks5 | mixed | geonode
    enabled: bool = True
    builtin: bool = True
    last_status: str = ""
    last_count: int = 0
    last_fetch: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Source":
        return cls(
            id=d.get("id") or re.sub(r"\W+", "_", d.get("url", ""))[:40],
            name=d.get("name") or d.get("url", "")[:40],
            url=d.get("url", ""),
            kind=d.get("kind", "http"),
            enabled=bool(d.get("enabled", True)),
            builtin=bool(d.get("builtin", False)),
            last_status=d.get("last_status", ""),
            last_count=int(d.get("last_count", 0) or 0),
            last_fetch=float(d.get("last_fetch", 0) or 0),
        )


def default_sources() -> list[Source]:
    """Проверенные рабочие источники (HTTP/HTTPS/SOCKS4/SOCKS5)."""
    raw = [
        ("proxyscrape_http", "ProxyScrape — HTTP",
         "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
         "http", True),
        ("proxyscrape_s4", "ProxyScrape — SOCKS4",
         "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all",
         "socks4", True),
        ("proxyscrape_s5", "ProxyScrape — SOCKS5",
         "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all",
         "socks5", True),
        ("monosans_http", "monosans — HTTP",
         "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "http", True),
        ("monosans_s4", "monosans — SOCKS4",
         "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt", "socks4", True),
        ("monosans_s5", "monosans — SOCKS5",
         "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", "socks5", True),
        ("thespeedx_http", "TheSpeedX — HTTP",
         "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http", True),
        ("thespeedx_s4", "TheSpeedX — SOCKS4",
         "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", "socks4", False),
        ("thespeedx_s5", "TheSpeedX — SOCKS5",
         "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5", False),
        ("proxifly_all", "Proxifly — все типы",
         "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt", "mixed", True),
        ("geonode", "GeoNode — с гео и анонимностью",
         "https://proxylist.geonode.com/api/proxy-list?limit=300&page=1&sort_by=lastChecked&sort_type=desc",
         "geonode", True),
        ("vakhov_http", "vakhov — свежие HTTP",
         "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt", "http", True),
        ("mmpx12_http", "mmpx12 — HTTP",
         "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt", "http", False),
        ("clarketm", "clarketm — HTTP",
         "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt", "http", False),
        ("roosterkid_https", "roosterkid — HTTPS",
         "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt", "https", False),
        ("hookzof_s5", "hookzof — SOCKS5",
         "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", "socks5", False),
        ("jetkai_http", "jetkai — HTTP",
         "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt", "http", False),
        ("databay_http", "Databay — HTTP",
         "https://cdn.jsdelivr.net/gh/databay-labs/free-proxy-list@master/http.txt", "http", False),
        ("sunny9577", "sunny9577 — сборный",
         "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/proxies.txt", "mixed", False),
        ("ercin_http", "ErcinDedeoglu — HTTP (большой)",
         "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt", "http", False),
        ("murongpig", "MuRongPIG — HTTP (большой)",
         "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt", "http", False),
        ("anonym0us_https", "Anonym0usWork — HTTPS",
         "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/https_proxies.txt", "https", False),
        ("proxylistdownload", "proxy-list.download — HTTP",
         "https://www.proxy-list.download/api/v1/get?type=http", "http", False),
        # SPYS.ONE публикует официальные TXT-списки на spys.me.
        # HTML-страницы SPYS.ONE автоматически не парсим: это прямо запрещено
        # владельцем сервиса из-за нагрузки на сайт.
        ("spys_one_http", "SPYS.ONE — HTTP/HTTPS (официальный TXT)",
         "https://spys.me/proxy.txt", "spys_http", True),
        ("spys_one_socks", "SPYS.ONE — SOCKS (официальный TXT)",
         "https://spys.me/socks.txt", "spys_socks", True),
    ]
    return [Source(id=i, name=n, url=u, kind=k, enabled=e) for i, n, u, k, e in raw]


def load_sources(settings) -> list[Source]:
    saved = settings.get("sources") or []
    if not saved:
        src = default_sources()
        settings.set("sources", [s.to_dict() for s in src])
        settings.set("sources_schema", 2)
        return src
    src = [Source.from_dict(d) for d in saved]
    # Однократная миграция старых профилей. Маркер не даст повторно добавлять
    # встроенный источник, если пользователь позднее сознательно его удалит.
    schema = int(settings.get("sources_schema", 0) or 0)
    if schema < 2:
        known_ids = {item.id for item in src}
        for default in default_sources():
            if default.id in ("spys_one_http", "spys_one_socks") and default.id not in known_ids:
                src.append(default)
        settings.set("sources", [item.to_dict() for item in src])
        settings.set("sources_schema", 2)
        settings.save()
    return src


def save_sources(settings, sources: list[Source]) -> None:
    settings.set("sources", [s.to_dict() for s in sources])
    settings.save()


def parse_source_payload(text: str, kind: str, source_name: str, limit: int = 4000) -> list[Proxy]:
    """Разбор ответа источника в список прокси."""
    if kind == "geonode":
        return _parse_geonode(text, source_name, limit)
    if kind in ("spys_http", "spys_socks"):
        return _parse_spys_txt(text, kind, source_name, limit)
    default_scheme = kind if kind in ("http", "https", "socks4", "socks5") else "http"
    items = parse_text(text, default_scheme=default_scheme)
    out, seen = [], set()
    for p in items:
        if p.key in seen:
            continue
        seen.add(p.key)
        p.source = source_name
        out.append(p)
        if len(out) >= limit:
            break
    return out


def _parse_spys_txt(text: str, kind: str, source_name: str, limit: int) -> list[Proxy]:
    """Разбирает только официальные TXT-выгрузки SPYS.ONE / spys.me.

    Формат строки: IP:PORT CC-N|A|H[-S][!] +/-
    N = no anonymity, A = anonymous, H = high anonymity, S = SSL support.
    Символ ! — дополнительная отметка источника; + / - — Google passed.
    """
    out: list[Proxy] = []
    seen: set[str] = set()
    row_re = re.compile(
        r"^\s*(?P<host>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})"
        r"\s+(?P<country>[A-Z]{2})-(?P<anon>[NAH])(?:-(?P<ssl>S))?!?"
        r"\s+(?:[+-])\s*$"
    )
    scheme = "socks5" if kind == "spys_socks" else "http"
    anon_map = {"N": "transparent", "A": "anonymous", "H": "elite"}
    for line in text.splitlines():
        match = row_re.match(line)
        if not match:
            continue
        host = match.group("host")
        octets = host.split(".")
        if any(not part.isdigit() or not 0 <= int(part) <= 255 for part in octets):
            continue
        port = int(match.group("port"))
        if not 1 <= port <= 65535:
            continue
        proxy = Proxy(host=host, port=port, scheme=scheme, source=source_name)
        proxy.country = match.group("country")
        proxy.anonymity = anon_map[match.group("anon")]
        proxy.https_ok = bool(match.group("ssl")) if kind == "spys_http" else False
        if proxy.key in seen:
            continue
        seen.add(proxy.key)
        out.append(proxy)
        if len(out) >= limit:
            break
    return out


def _parse_geonode(text: str, source_name: str, limit: int) -> list[Proxy]:
    out: list[Proxy] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for item in data.get("data", [])[:limit]:
        try:
            host = item.get("ip") or ""
            port = int(item.get("port") or 0)
            if not host or not port:
                continue
            protocols = [normalize_scheme(x) for x in (item.get("protocols") or ["http"])]
            scheme = "socks5" if "socks5" in protocols else ("socks4" if "socks4" in protocols else protocols[0])
            p = Proxy(host=host, port=port, scheme=scheme, source=source_name)
            p.country = (item.get("country") or "").upper()
            p.country_name = item.get("country") or ""
            p.city = item.get("city") or ""
            p.isp = item.get("isp") or item.get("organisation") or ""
            anon = (item.get("anonymityLevel") or "").lower()
            if anon in ("elite", "high anonymity", "high"):
                p.anonymity = "elite"
            elif anon in ("anonymous", "medium"):
                p.anonymity = "anonymous"
            elif anon in ("transparent", "low"):
                p.anonymity = "transparent"
            out.append(p)
        except Exception:
            continue
    return out


def guess_kind(url: str) -> str:
    u = url.lower()
    if "geonode" in u:
        return "geonode"
    if "socks5" in u:
        return "socks5"
    if "socks4" in u:
        return "socks4"
    if "protocol=socks5" in u:
        return "socks5"
    if "protocol=socks4" in u:
        return "socks4"
    if "https_proxies" in u or "https_raw" in u or "type=https" in u:
        return "https"
    if "all/data.txt" in u or "proxies.txt" in u:
        return "mixed"
    return "http"
