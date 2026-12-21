"""Автономные тесты движка: парсинг, SOCKS4/5, HTTP-прокси, CONNECT, проверка, хранилище.

Запуск:  python -m unittest discover -s tests -v
Сетевые тесты (реальные источники) включаются флагом:  PS_NET_TESTS=1 python -m unittest ...
"""
from __future__ import annotations

import gzip
import io
import json
import os
import socket
import socketserver
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import httpclient, socks  # noqa: E402
from app.fetcher import http_get  # noqa: E402
from unittest.mock import patch  # noqa: E402
from app.checker import CheckJob, analyze_anonymity, parse_judge  # noqa: E402
from app.config import Settings  # noqa: E402
from app.chrome_proxy import find_chrome_proxy_extensions  # noqa: E402
from app.core import Core  # noqa: E402
from app.models import ALIVE, DEAD, Proxy, parse_line, parse_text  # noqa: E402
from app.rotator import Rotator  # noqa: E402
from app.sources import parse_source_payload, default_sources, load_sources  # noqa: E402
from app.storage import ProxyStore, filter_proxies  # noqa: E402
from app.history import EventHistory  # noqa: E402
from app.winproxy import SystemProxy, proxy_server_string, proxy_bypass_string  # noqa: E402
from app.proxy_gateway import LocalProxyGateway  # noqa: E402

MY_IP = "203.0.113.7"



class TestFetchSafety(unittest.TestCase):
    def _response(self, body: bytes, encoding: str = ""):
        class Response(io.BytesIO):
            headers = {"Content-Encoding": encoding}
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.close()
        class Opener:
            def open(self, request, timeout=0):
                return Response(body)
        return Opener()

    def test_rejects_non_http_source_url(self):
        with self.assertRaises(ValueError):
            http_get("file:///etc/passwd")

    def test_rejects_oversized_plain_response(self):
        with patch("app.fetcher.urllib.request.build_opener", return_value=self._response(b"12345")):
            with self.assertRaisesRegex(ValueError, "превышает лимит"):
                http_get("https://example.test/list", max_bytes=4)

    def test_rejects_gzip_expansion_beyond_limit(self):
        body = gzip.compress(b"A" * 10000)
        with patch("app.fetcher.urllib.request.build_opener", return_value=self._response(body, "gzip")):
            with self.assertRaisesRegex(ValueError, "превышает лимит"):
                http_get("https://example.test/list", max_bytes=128)

    def test_accepts_small_gzip_response(self):
        expected = b"1.2.3.4:8080\n"
        body = gzip.compress(expected)
        with patch("app.fetcher.urllib.request.build_opener", return_value=self._response(body, "gzip")):
            self.assertEqual(http_get("https://example.test/list", max_bytes=128), expected)

    def test_http_client_rejects_gzip_expansion_beyond_limit(self):
        body = gzip.compress(b"A" * 10000)
        with self.assertRaisesRegex(ValueError, "превышает лимит"):
            httpclient._decompress(body, {"content-encoding": "gzip"}, 128)

class TestChromeProxyConflictDetection(unittest.TestCase):
    def test_detects_enabled_proxy_extensions_and_ignores_disabled_or_system_mode(self):
        root = Path(tempfile.mkdtemp())
        profile = root / "Default"
        extensions = profile / "Extensions"
        (extensions / "active" / "1.0" / "_locales" / "ru").mkdir(parents=True)
        (extensions / "active" / "1.0" / "_locales" / "ru" / "messages.json").write_text(
            json.dumps({"extension_name": {"message": "Тестовый прокси"}}), encoding="utf-8")
        entries = {
            "active": {
                "active_permissions": {"api": ["proxy"]},
                "manifest": {"name": "__MSG_extension_name__", "current_locale": "ru"},
                "path": "active/1.0",
                "preferences": {"proxy": {"mode": "pac_script"}},
            },
            "disabled": {
                "active_permissions": {"api": ["proxy"]},
                "disable_reasons": [1],
                "manifest": {"name": "Disabled"},
                "preferences": {"proxy": {"mode": "fixed_servers"}},
            },
            "system": {
                "active_permissions": {"api": ["proxy"]},
                "manifest": {"name": "System mode"},
                "preferences": {"proxy": {"mode": "system"}},
            },
        }
        profile.mkdir(parents=True, exist_ok=True)
        (profile / "Secure Preferences").write_text(
            json.dumps({"extensions": {"settings": entries}}), encoding="utf-8")
        found = find_chrome_proxy_extensions(root)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], "active")
        self.assertEqual(found[0]["name"], "Тестовый прокси")
        self.assertEqual(found[0]["mode"], "pac_script")

    def test_missing_chrome_profile_returns_empty(self):
        root = Path(tempfile.mkdtemp()) / "missing"
        self.assertEqual(find_chrome_proxy_extensions(root), [])


class TestAutoRefresh(unittest.TestCase):
    class FakeSettings:
        def __init__(self, enabled=True, minutes=60):
            self.values = {"fetch.auto_refresh": enabled, "fetch.refresh_interval_min": minutes}
        def get(self, key, default=None):
            return self.values.get(key, default)

    def _core_stub(self, enabled=True, minutes=60):
        core = Core.__new__(Core)
        core.settings = self.FakeSettings(enabled, minutes)
        core._auto_refresh_due = None
        core.events = []
        core.emit = lambda kind, **data: core.events.append((kind, data))
        core.fetch_job = None
        core.sources = [type("SourceStub", (), {"enabled": True})()]
        core.fetch_sources = lambda: True
        return core

    def test_interval_is_clamped(self):
        core = self._core_stub(minutes=1)
        self.assertEqual(core._auto_refresh_interval(), 15 * 60)
        core.settings.values["fetch.refresh_interval_min"] = 9999
        self.assertEqual(core._auto_refresh_interval(), 24 * 60 * 60)

    def test_first_tick_schedules_without_immediate_network_request(self):
        core = self._core_stub()
        self.assertFalse(core._auto_refresh_tick(now=100.0))
        self.assertEqual(core._auto_refresh_due, 3700.0)

    def test_due_tick_starts_refresh_and_resets_deadline(self):
        core = self._core_stub(minutes=15)
        core._auto_refresh_due = 100.0
        self.assertTrue(core._auto_refresh_tick(now=101.0))
        self.assertEqual(core._auto_refresh_due, 1001.0)
        self.assertTrue(any(kind == "log" for kind, _ in core.events))

    def test_disabled_scheduler_clears_deadline(self):
        core = self._core_stub(enabled=False)
        core._auto_refresh_due = 123.0
        self.assertFalse(core._auto_refresh_tick(now=124.0))
        self.assertIsNone(core._auto_refresh_due)

    def test_scheduler_skips_when_fetch_is_already_running(self):
        core = self._core_stub()
        core._auto_refresh_due = 100.0
        core.fetch_job = type("RunningJob", (), {"running": True})()
        self.assertFalse(core._auto_refresh_tick(now=101.0))
        self.assertEqual(core._auto_refresh_due, 100.0)

    def test_scheduler_does_not_poll_when_all_sources_are_disabled(self):
        core = self._core_stub()
        core._auto_refresh_due = 100.0
        core.sources = [type("SourceStub", (), {"enabled": False})()]
        called = []
        core.fetch_sources = lambda: called.append(True)
        self.assertFalse(core._auto_refresh_tick(now=101.0))
        self.assertEqual(called, [])
        self.assertEqual(core._auto_refresh_due, 3701.0)


class TestBrowserBridgeStartup(unittest.TestCase):
    def test_optional_bridge_stays_stopped_when_disabled(self):
        core = Core.__new__(Core)
        core.browser_proxy_enabled = False
        core.browser_bridge = SimpleNamespace(
            start=lambda: self.fail("Browser Bridge must not start while disabled")
        )
        core.events = []
        core.emit = lambda kind, **data: core.events.append((kind, data))
        self.assertFalse(core._start_browser_bridge())
        self.assertEqual(core.events, [])

    def test_optional_bridge_starts_when_enabled(self):
        core = Core.__new__(Core)
        core.browser_proxy_enabled = True
        core.gateway = SimpleNamespace(running=True)
        core.rotator = SimpleNamespace(active=None)
        core.browser_bridge = SimpleNamespace(start=lambda: (True, "started"))
        core.events = []
        core.emit = lambda kind, **data: core.events.append((kind, data))
        self.assertTrue(core._start_browser_bridge())
        self.assertEqual(core.events, [("log", {"message": "started"})])


# ------------------------------------------------------------------ моки
def _http_response(path: str, headers: dict, inject_leak: bool = False) -> bytes:
    if path.startswith("/204"):
        return b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    if path.startswith("/judge"):
        echoed = dict(headers)
        if inject_leak:
            echoed["X-Forwarded-For"] = MY_IP
            echoed["Via"] = "1.1 mock-proxy"
        body = json.dumps({"origin": MY_IP if inject_leak else "198.51.100.5",
                           "headers": echoed}).encode()
        return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    if path.startswith("/post"):
        return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def _read_head(sock: socket.socket) -> tuple[str, dict]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n")[0].decode("latin-1")
    lines = head.split("\r\n")
    request_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return request_line, headers


class _HTTPProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5)
        try:
            line, headers = _read_head(self.request)
            if not line:
                return
            parts = line.split()
            if parts[0] == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                line2, headers2 = _read_head(self.request)
                path = line2.split()[1] if len(line2.split()) > 1 else "/"
                self.request.sendall(_http_response(path, headers2, self.server.leak))
                return
            target = parts[1] if len(parts) > 1 else "/"
            path = target.split("://", 1)[-1]
            path = path[path.find("/"):] if "/" in path else "/"
            self.request.sendall(_http_response(path, headers, self.server.leak))
        except OSError:
            pass


class _SocksHandler(socketserver.BaseRequestHandler):
    version = 5

    def handle(self) -> None:
        self.request.settimeout(5)
        try:
            if self.version == 5:
                greet = self.request.recv(2)
                nmethods = greet[1]
                self.request.recv(nmethods)
                self.request.sendall(b"\x05\x00")
                req = self.request.recv(4)
                atyp = req[3]
                if atyp == 1:
                    self.request.recv(4)
                elif atyp == 3:
                    ln = self.request.recv(1)[0]
                    self.request.recv(ln)
                self.request.recv(2)
                self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            else:
                head = self.request.recv(8)
                rest = b""
                while not rest.endswith(b"\x00"):
                    c = self.request.recv(1)
                    if not c:
                        break
                    rest += c
                if head[4:8] == b"\x00\x00\x00\x01":  # socks4a — читаем имя
                    name = b""
                    while not name.endswith(b"\x00"):
                        c = self.request.recv(1)
                        if not c:
                            break
                        name += c
                self.request.sendall(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
            line, headers = _read_head(self.request)
            path = line.split()[1] if len(line.split()) > 1 else "/"
            self.request.sendall(_http_response(path, headers, self.server.leak))
        except OSError:
            pass


class _Socks5Handler(_SocksHandler):
    version = 5


class _Socks4Handler(_SocksHandler):
    version = 4


def start_server(handler, leak=False):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    srv.leak = leak
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def make_settings(tmp: Path, port: int, **over) -> Settings:
    st = Settings(path=tmp / "config.json")
    st.set("targets.http_url", f"http://mock.test:{port}/204")
    st.set("targets.https_url", f"https://mock.test:{port}/204")
    st.set("targets.post_url", f"http://mock.test:{port}/post")
    st.set("targets.judges", [f"http://mock.test:{port}/judge"])
    st.set("checker.workers", 4)
    st.set("checker.timeout_ms", 3000)
    st.set("checker.check_https", False)
    st.set("checker.check_anonymity", True)
    st.set("checker.auto_detect_type", False)
    st.set("checker.retries", 0)
    st.set("geo.enabled", False)
    for k, v in over.items():
        st.set(k, v)
    return st


def run_check(proxies, settings, my_ip=MY_IP):
    events = []
    job = CheckJob(proxies, settings, events.append, my_ip=my_ip)
    job.start()
    for t in job._threads:
        t.join(timeout=30)
    return events


# ------------------------------------------------------------------ тесты
class TestParsing(unittest.TestCase):
    def test_formats(self):
        cases = {
            "1.2.3.4:8080": ("1.2.3.4", 8080, "http", ""),
            "socks5://5.6.7.8:1080": ("5.6.7.8", 1080, "socks5", ""),
            "socks4://1.1.1.1:4145": ("1.1.1.1", 4145, "socks4", ""),
            "http://user:pass@9.9.9.9:3128": ("9.9.9.9", 3128, "http", "user"),
            "10.0.0.1:8080:admin:secret": ("10.0.0.1", 8080, "http", "admin"),
            "proxy.example.com:80": ("proxy.example.com", 80, "http", ""),
        }
        for text, (host, port, scheme, user) in cases.items():
            p = parse_line(text)
            self.assertIsNotNone(p, text)
            self.assertEqual((p.host, p.port, p.scheme, p.username), (host, port, scheme, user), text)

    def test_bad_lines(self):
        for bad in ("", "hello", "1.2.3.4", "1.2.3.4:99999", "# comment"):
            self.assertIsNone(parse_line(bad), bad)

    def test_bulk_and_scheme_default(self):
        items = parse_text("1.2.3.4:80\n5.6.7.8:1080\n", default_scheme="socks5")
        self.assertEqual(len(items), 2)
        self.assertTrue(all(p.scheme == "socks5" for p in items))

    def test_spys_me_annotated_text_import(self):
        payload = (
            "Proxy list (#400) updated at Thu, 03 Dec 26 10:58:02 +0300\n"
            "Socks proxy=https://spys.me/socks.txt\n"
            "IP address:Port CountryCode-Anonymity(Noa/Anm/Hia)-SSL_support(S)-Google_passed(+)\n"
            "181.191.223.181:999 AR-N! -\n"
            "185.200.37.66:8080 TR-N-S! -\n"
            "103.18.45.234:8080 ID-N! -\n"
            "103.165.126.65:8080 ID-N -\n"
            "45.233.169.24:999 CO-N-S! +\n"
            "103.106.219.171:8081 ID-N-S -\n"
            "191.44.91.60:8080 PL-N! -\n"
            "85.30.219.207:80 RU-N! -\n"
            "113.160.115.254:8080 VN-N -\n"
            "180.191.140.185:8082 PH-N! -\n"
            "103.120.76.34:8085 ID-N-S -\n"
            "202.165.201.74:3128 PG-N -\n"
            "103.80.99.204:8080 ID-N -\n"
            "161.22.34.57:999 VE-N! -\n"
            "103.81.104.201:3128 BD-N! -\n"
            "129.150.39.242:8118 SG-H -\n"
            "77.50.183.34:8080 RU-N! -\n"
            "187.250.161.28:999 MX-N -\n"
            "38.159.63.8:999 VE-N -\n"
            "124.217.33.148:8082 PH-N! -\n"
            "45.240.232.62:8080 EG-N -\n"
            "200.115.96.50:999 HN-N! -\n"
            "201.54.176.64:8080 BR-N -\n"
            "31.28.4.192:80 RU-H +\n"
            "202.150.141.98:3128 ID-H -\n"
        )
        items = parse_text(payload)
        self.assertEqual(len(items), 25)
        self.assertTrue(all(p.scheme == "socks5" for p in items))
        self.assertEqual(items[0].address, "181.191.223.181:999")
        self.assertEqual(items[0].country, "AR")
        self.assertEqual(items[0].anonymity, "transparent")
        self.assertTrue(items[1].https_ok)
        self.assertEqual(items[15].anonymity, "elite")
        self.assertEqual(items[24].address, "202.150.141.98:3128")

    def test_spys_me_text_respects_explicit_protocol(self):
        payload = "Socks proxy=https://spys.me/socks.txt\n1.2.3.4:1080 RU-H +\n"
        items = parse_text(payload, default_scheme="socks4")
        self.assertEqual(items[0].scheme, "socks4")

    def test_geonode(self):
        payload = json.dumps({"data": [{"ip": "1.2.3.4", "port": "8080", "protocols": ["socks5"],
                                        "country": "DE", "city": "Berlin", "anonymityLevel": "elite"}]})
        items = parse_source_payload(payload, "geonode", "GeoNode")
        self.assertEqual(items[0].scheme, "socks5")
        self.assertEqual(items[0].country, "DE")
        self.assertEqual(items[0].anonymity, "elite")

    def test_spys_http_txt_metadata(self):
        payload = (
            "Proxy list (#3) updated at today\n"
            "IP address:Port CountryCode-Anonymity(Noa/Anm/Hia)-SSL_support(S)-Google_passed(+)\n"
            "1.2.3.4:8080 DE-H-S +\n"
            "5.6.7.8:3128 US-A! -\n"
            "9.9.9.9:80 FR-N -\n"
            "not a proxy\n"
        )
        items = parse_source_payload(payload, "spys_http", "SPYS.ONE HTTP")
        self.assertEqual(len(items), 3)
        self.assertEqual((items[0].scheme, items[0].country, items[0].anonymity, items[0].https_ok),
                         ("http", "DE", "elite", True))
        self.assertEqual((items[1].country, items[1].anonymity, items[1].https_ok),
                         ("US", "anonymous", False))
        self.assertEqual(items[2].anonymity, "transparent")

    def test_spys_socks_txt_protocol(self):
        payload = "1.2.3.4:1080 RU-H +\n2.3.4.5:4145 US-H! -\n"
        items = parse_source_payload(payload, "spys_socks", "SPYS.ONE SOCKS")
        self.assertEqual([p.scheme for p in items], ["socks5", "socks5"])
        self.assertEqual(items[0].country, "RU")

    def test_spys_sources_are_default_and_migrate(self):
        ids = {s.id for s in default_sources()}
        self.assertTrue({"spys_one_http", "spys_one_socks"}.issubset(ids))

        class FakeSettings:
            def __init__(self):
                self.value = [{"id": "custom", "name": "Custom", "url": "https://example.com/list.txt",
                               "kind": "http", "enabled": False, "builtin": False}]
                self.schema = 0
                self.saved = False
            def get(self, key, default=None):
                return self.schema if key == "sources_schema" else self.value
            def set(self, key, value):
                if key == "sources_schema":
                    self.schema = value
                else:
                    self.value = value
            def save(self):
                self.saved = True

        settings = FakeSettings()
        loaded = load_sources(settings)
        self.assertEqual(loaded[0].id, "custom")
        self.assertFalse(loaded[0].enabled)
        self.assertTrue({"spys_one_http", "spys_one_socks"}.issubset({s.id for s in loaded}))
        self.assertTrue(settings.saved)
        # После миграции удалённый пользователем источник не возвращается.
        settings.value = [item for item in settings.value if item["id"] != "spys_one_http"]
        loaded_again = load_sources(settings)
        self.assertNotIn("spys_one_http", {item.id for item in loaded_again})


class TestAnonymity(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(analyze_anonymity({"Host": "x"}, MY_IP, "1.1.1.1"), "elite")
        self.assertEqual(analyze_anonymity({"Via": "1.1 proxy"}, MY_IP, "1.1.1.1"), "anonymous")
        self.assertEqual(analyze_anonymity({"X-Forwarded-For": MY_IP}, MY_IP, "1.1.1.1"), "transparent")
        self.assertEqual(analyze_anonymity({}, MY_IP, MY_IP), "transparent")
        self.assertEqual(analyze_anonymity({"X-Forwarded-For": "8.8.8.8"}, MY_IP, "1.1.1.1"), "anonymous")

    def test_judge_formats(self):
        self.assertEqual(parse_judge('{"origin":"1.2.3.4","headers":{"Via":"x"}}')["ip"], "1.2.3.4")
        self.assertEqual(parse_judge("ip=5.6.7.8\nloc=DE\ncolo=FRA")["country"], "DE")
        self.assertEqual(parse_judge('{"ip":"9.9.9.9"}')["ip"], "9.9.9.9")
        self.assertEqual(parse_judge('{"query":"8.8.8.8","countryCode":"US"}')["country"], "US")


class TestProxyProtocols(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http_srv, cls.http_port = start_server(_HTTPProxyHandler)
        cls.leak_srv, cls.leak_port = start_server(_HTTPProxyHandler, leak=True)
        cls.s5_srv, cls.s5_port = start_server(_Socks5Handler)
        cls.s4_srv, cls.s4_port = start_server(_Socks4Handler)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.http_srv, cls.leak_srv, cls.s5_srv, cls.s4_srv):
            s.shutdown()
            s.server_close()

    def test_http_proxy_request(self):
        p = Proxy("127.0.0.1", self.http_port, "http")
        r = httpclient.fetch(p, "http://mock.test/judge", timeout=5)
        self.assertTrue(r.ok, r.error)
        self.assertIn("headers", r.text)

    def test_socks5_request(self):
        p = Proxy("127.0.0.1", self.s5_port, "socks5")
        r = httpclient.fetch(p, "http://mock.test/204", timeout=5)
        self.assertEqual(r.status, 204, r.error)

    def test_socks4a_request(self):
        p = Proxy("127.0.0.1", self.s4_port, "socks4")
        r = httpclient.fetch(p, "http://mock.test/204", timeout=5)
        self.assertEqual(r.status, 204, r.error)

    def test_connect_tunnel(self):
        p = Proxy("127.0.0.1", self.http_port, "http")
        sock = httpclient.open_tunnel(p, "mock.test", 443, timeout=5, tls=False)
        sock.sendall(b"GET /204 HTTP/1.1\r\nHost: mock.test\r\n\r\n")
        data = sock.recv(200)
        sock.close()
        self.assertIn(b"204", data)

    def test_dead_port(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = Proxy("127.0.0.1", port, "http")
        r = httpclient.fetch(p, "http://mock.test/204", timeout=2)
        self.assertTrue(r.error)

    def test_check_alive_and_elite(self):
        with tempfile.TemporaryDirectory() as td:
            st = make_settings(Path(td), self.http_port)
            p = Proxy("127.0.0.1", self.http_port, "http")
            run_check([p], st)
            self.assertEqual(p.status, ALIVE, p.error)
            self.assertIsNotNone(p.latency_ms)
            self.assertEqual(p.anonymity, "elite")
            self.assertEqual(p.exit_ip, "198.51.100.5")

    def test_check_transparent(self):
        with tempfile.TemporaryDirectory() as td:
            st = make_settings(Path(td), self.leak_port)
            p = Proxy("127.0.0.1", self.leak_port, "http")
            run_check([p], st)
            self.assertEqual(p.status, ALIVE)
            self.assertEqual(p.anonymity, "transparent")

    def test_check_socks5_and_post(self):
        with tempfile.TemporaryDirectory() as td:
            st = make_settings(Path(td), self.s5_port, **{"checker.check_post": True})
            p = Proxy("127.0.0.1", self.s5_port, "socks5")
            run_check([p], st)
            self.assertEqual(p.status, ALIVE, p.error)
            self.assertTrue(p.post_ok)

    def test_auto_detect_type(self):
        with tempfile.TemporaryDirectory() as td:
            st = make_settings(Path(td), self.s5_port, **{"checker.auto_detect_type": True})
            p = Proxy("127.0.0.1", self.s5_port, "http")   # заявлен неверно
            run_check([p], st)
            self.assertEqual(p.status, ALIVE, p.error)
            self.assertEqual(p.scheme, "socks5")

    def test_dead_detection(self):
        with tempfile.TemporaryDirectory() as td:
            st = make_settings(Path(td), 1)  # заведомо закрытый порт
            p = Proxy("127.0.0.1", 1, "http")
            run_check([p], st)
            self.assertEqual(p.status, DEAD)

    def test_socks5_auth_reject(self):
        p = Proxy("127.0.0.1", self.s5_port, "socks5", "u", "p")
        r = httpclient.fetch(p, "http://mock.test/204", timeout=3)
        # мок не поддерживает user/pass → корректная ошибка, а не зависание
        self.assertTrue(r.error or r.status)


class TestProxyReliability(unittest.TestCase):
    def test_bayesian_reliability_uses_sample_size(self):
        one = Proxy("1.1.1.1", 80)
        one.status = ALIVE
        one.checks = one.successes = 1

        stable = Proxy("2.2.2.2", 80)
        stable.status = ALIVE
        stable.checks = stable.successes = 20

        self.assertAlmostEqual(one.reliability(), 0.6)
        self.assertAlmostEqual(stable.reliability(), 22 / 24)
        self.assertGreater(stable.quality(), one.quality())

    def test_failures_reduce_reliability(self):
        good = Proxy("3.3.3.3", 80)
        good.checks, good.successes, good.fails = 10, 10, 0
        flaky = Proxy("4.4.4.4", 80)
        flaky.checks, flaky.successes, flaky.fails = 10, 6, 4
        self.assertGreater(good.reliability(), flaky.reliability())

    def test_empty_history_is_neutral(self):
        p = Proxy("5.5.5.5", 80)
        self.assertEqual(p.reliability(), 0.5)


class TestQualityAndHistory(unittest.TestCase):
    def test_quality_score_is_bounded_and_rewards_speed(self):
        slow = Proxy("1.1.1.1", 80)
        slow.status = ALIVE
        slow.latency_ms = 250
        slow.anonymity = "anonymous"
        fast = Proxy("2.2.2.2", 80)
        fast.status = ALIVE
        fast.latency_ms = 250
        fast.anonymity = "anonymous"
        fast.speed_kbps = 2500
        self.assertGreaterEqual(slow.quality_score(), 0)
        self.assertLessEqual(fast.quality_score(), 100)
        self.assertGreater(fast.quality_score(), slow.quality_score())
        self.assertEqual(Proxy("3.3.3.3", 80).quality_score(), 0)

    def test_event_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = EventHistory(Path(tmp) / "history.jsonl")
            history.append({"type": "check", "proxy": "1.2.3.4:80", "status": "alive"})
            # Запись буферизуется и сбрасывается при чтении журнала.
            self.assertEqual(history.path.exists(), False)
            rows = history.recent(10)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["proxy"], "1.2.3.4:80")
            self.assertIn("ts", rows[0])


class TestProxyBypass(unittest.TestCase):
    def test_private_lan_ranges_are_always_bypassed_and_custom_entries_preserved(self):
        class SettingsStub:
            def get(self, key, default=None):
                return {
                    "windows.bypass_list": "corp.internal;10.*",
                    "windows.bypass_local": False,
                }.get(key, default)

        entries = proxy_bypass_string(SettingsStub()).split(";")
        self.assertIn("corp.internal", entries)
        self.assertIn("10.*", entries)
        self.assertIn("127.*", entries)
        self.assertIn("192.168.*", entries)
        self.assertIn("172.16.*", entries)
        self.assertIn("172.31.*", entries)
        self.assertNotIn("<local>", entries)


class TestShutdownSafety(unittest.TestCase):
    def test_shutdown_reports_restore_failure_and_keeps_gateway_running(self):
        class FakeThread:
            def is_alive(self): return False
        class FakeRotator:
            active = Proxy("8.8.8.8", 8080, "http")
            def stop(self): pass
            def join(self, timeout): pass
            def deactivate(self): return False
        class FakeGeo:
            def stop(self): pass
            def join(self, timeout): pass
            def save(self): pass
        class FakeSaver:
            def save(self, *args, **kwargs): pass
            def flush(self): pass

        core = Core.__new__(Core)
        core._auto_refresh_stop = threading.Event()
        core._auto_refresh_thread = FakeThread()
        core.stop_check = lambda: None
        core.stop_fetch = lambda: None
        core.rotator = FakeRotator()
        core.geo = FakeGeo()
        core.check_job = None
        core.fetch_job = None
        core.store = FakeSaver()
        core.settings = FakeSaver()
        core.history = FakeSaver()
        core.system_proxy = SimpleNamespace(applied_state={"ProxyEnable": 1})
        core.gateway = SimpleNamespace(stop=lambda: self.fail("gateway must remain available"))
        core.browser_bridge = SimpleNamespace(stop=lambda: self.fail("bridge must remain available"))
        events = []
        core.emit = lambda kind, **data: events.append((kind, data))

        self.assertFalse(core.shutdown())
        self.assertTrue(any(kind == "shutdown_error" for kind, _ in events))


class TestStorageAndRotation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = ProxyStore(path=self.root / "proxies.json")
        self.settings = Settings(path=self.root / "config.json")

    def tearDown(self):
        self.tmp.cleanup()

    def _fill(self):
        a = Proxy("1.1.1.1", 80, "http"); a.status = ALIVE; a.latency_ms = 100; a.anonymity = "elite"; a.https_ok = True
        b = Proxy("2.2.2.2", 1080, "socks5"); b.status = ALIVE; b.latency_ms = 900; b.anonymity = "anonymous"
        c = Proxy("3.3.3.3", 3128, "http"); c.status = DEAD
        d = Proxy("4.4.4.4", 8080, "http"); d.status = ALIVE; d.latency_ms = 200; d.anonymity = "elite"; d.country = "DE"
        self.store.add_many([a, b, c, d])
        return a, b, c, d

    def test_dedupe_and_persist(self):
        self._fill()
        self.assertEqual(self.store.add_many([Proxy("1.1.1.1", 80)]), 0)
        self.assertEqual(len(self.store), 4)
        self.store.save(force=True)
        again = ProxyStore(path=self.root / "proxies.json")
        self.assertEqual(len(again), 4)

    def test_loads_legacy_list_format(self):
        path = self.root / "legacy.json"
        path.write_text(json.dumps([{"host": "8.8.8.8", "port": 8080}]), encoding="utf-8")
        loaded = ProxyStore(path=path)
        self.assertEqual(len(loaded), 1)

    def test_dirty_flag_survives_failed_save(self):
        self.store.add_many([Proxy("9.9.9.9", 80)])
        with patch("app.storage.atomic_write_json", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.store.save()
        self.assertTrue(self.store._dirty)

    def test_filters(self):
        self._fill()
        self.assertEqual(len(filter_proxies(self.store.all(), "alive")), 3)
        self.assertEqual(len(filter_proxies(self.store.all(), "dead")), 1)
        self.assertEqual(len(filter_proxies(self.store.all(), "socks5")), 1)
        self.assertEqual(len(filter_proxies(self.store.all(), "elite")), 2)
        self.assertEqual(len(filter_proxies(self.store.all(), "fast")), 2)
        self.assertEqual(len(filter_proxies(self.store.all(), "all", query="DE")), 1)
        self.assertEqual(len(filter_proxies(self.store.all(), "all", max_latency=300)), 2)

    def test_export(self):
        self._fill()
        alive = self.store.alive()
        self.assertEqual(len(self.store.export(alive, "txt").splitlines()), 3)
        self.assertIn("socks5://", self.store.export(alive, "url"))
        self.assertIn(";", self.store.export(alive, "csv"))
        self.assertEqual(len(json.loads(self.store.export(alive, "json"))), 3)

    def test_rotation_choice(self):
        a, b, c, d = self._fill()
        self.settings.set("rotation.require_https", False)
        gateway = LocalProxyGateway(port=0)
        self.addCleanup(gateway.stop)
        rot = Rotator(self.store, self.settings, gateway, lambda *args, **kw: None)
        best = rot.pick_next()
        self.assertEqual(best.key, a.key)          # самый быстрый элитный
        rot.activate(best)
        self.assertIsNotNone(rot.active)
        nxt = rot.pick_next()
        self.assertNotEqual(nxt.key, best.key)     # не повторяется
        self.settings.set("rotation.countries", ["DE"])
        self.assertEqual(rot.pick_next().key, d.key)
        rot.deactivate()
        self.assertIsNone(rot.active)

    def test_rotation_candidates_prioritize_latency_before_quality(self):
        fast_lower_quality = Proxy("192.0.2.21", 8080)
        fast_lower_quality.status = ALIVE
        fast_lower_quality.latency_ms = 80
        fast_lower_quality.anonymity = "anonymous"
        fast_lower_quality.speed_kbps = 1

        slow_high_quality = Proxy("192.0.2.22", 8080)
        slow_high_quality.status = ALIVE
        slow_high_quality.latency_ms = 450
        slow_high_quality.anonymity = "elite"
        slow_high_quality.speed_kbps = 100000
        slow_high_quality.https_ok = True
        slow_high_quality.post_ok = True

        self.store.add_many([slow_high_quality, fast_lower_quality])
        self.settings.set("rotation.require_https", False)
        self.settings.set("rotation.min_anonymity", "")
        self.settings.set("rotation.schemes", ["http"])
        rot = Rotator(self.store, self.settings, LocalProxyGateway(port=0),
                      lambda *args, **kw: None)
        self.assertEqual(
            [p.key for p in rot.candidates()],
            [fast_lower_quality.key, slow_high_quality.key],
        )

    def test_deactivate_keeps_gateway_upstream_when_system_restore_fails(self):
        proxy = Proxy("8.8.8.8", 8080, "http")

        class Gateway:
            direct_called = False
            def set_direct(self):
                self.direct_called = True
                return True, "direct"

        class System:
            applied_state = {"ProxyEnable": 1}
            def disable(self):
                return False, "restore failed"

        gateway = Gateway()
        rot = Rotator(self.store, self.settings, gateway, lambda *args, **kw: None, System())
        rot.active = proxy

        self.assertFalse(rot.deactivate())
        self.assertIs(rot.active, proxy)
        self.assertFalse(gateway.direct_called)

    def test_apply_rejects_settings_that_do_not_persist(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)

        class RejectingSystemProxy(SystemProxy):
            def _write(self, enable, server, override, pac=""):
                # Имитируем внешнюю политику, которая не даёт сохранить параметры.
                return None

        sp = RejectingSystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup.json"
        sp.emu_path = self.root / "system_proxy.json"
        sp.emu_path.write_text(json.dumps({
            "ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "",
            "AutoConfigURL": ""
        }), encoding="utf-8")
        ok, message = sp.apply(Proxy("8.8.8.8", 8080, "http"))
        self.assertFalse(ok)
        self.assertIsNone(sp.active)
        self.assertIn("Windows не сохранила", message)

    def test_system_proxy_emulation(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)
        sp = SystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup_emulation.json"
        sp.emu_path = self.root / "system_proxy_emulation.json"
        p = Proxy("5.5.5.5", 8080, "socks5")
        ok, _ = sp.apply(p)
        self.assertTrue(ok)
        state = sp.read()
        self.assertEqual(state["ProxyEnable"], 1)
        self.assertIn("socks=5.5.5.5:8080", state["ProxyServer"])
        sp.disable()
        self.assertEqual(sp.read()["ProxyEnable"], 0)

    def test_recovers_stale_system_proxy_backup(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)
        sp = SystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup.json"
        sp.emu_path = self.root / "system_proxy.json"
        original = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "<local>",
                    "AutoConfigURL": "https://pac.example/proxy.pac"}
        owned = {"ProxyEnable": 1, "ProxyServer": "http=1.2.3.4:80",
                 "ProxyOverride": "", "AutoConfigURL": ""}
        sp.backup_path.write_text(json.dumps(original), encoding="utf-8")
        sp.backup_path.with_name("proxy_session.json").write_text(
            json.dumps({"version": 1, "states": [owned]}), encoding="utf-8"
        )
        sp.emu_path.write_text(json.dumps(owned), encoding="utf-8")
        self.assertTrue(sp.recover_stale_backup())
        self.assertEqual(sp.read(), original)
        self.assertFalse(sp.backup_path.exists())
        self.assertFalse(sp.backup_path.with_name("proxy_session.json").exists())

    def test_refuses_stale_backup_without_ownership_journal(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)
        sp = SystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup.json"
        sp.emu_path = self.root / "system_proxy.json"
        original = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "<local>",
                    "AutoConfigURL": ""}
        external = {"ProxyEnable": 1, "ProxyServer": "http=external.example:8080",
                    "ProxyOverride": "corp.internal", "AutoConfigURL": ""}
        sp.backup_path.write_text(json.dumps(original), encoding="utf-8")
        sp.emu_path.write_text(json.dumps(external), encoding="utf-8")

        self.assertFalse(sp.recover_stale_backup())
        self.assertEqual(sp.read(), external)
        self.assertTrue(sp.backup_path.exists())

    def test_disable_does_not_overwrite_external_proxy_changes(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)
        sp = SystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup.json"
        sp.emu_path = self.root / "system_proxy.json"
        initial = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "<local>",
                   "AutoConfigURL": ""}
        sp.emu_path.write_text(json.dumps(initial), encoding="utf-8")
        ok, _ = sp.apply(Proxy("8.8.8.8", 8080, "http"))
        self.assertTrue(ok)
        external = sp.read()
        external["ProxyOverride"] = "corp.internal"
        sp.emu_path.write_text(json.dumps(external), encoding="utf-8")

        ok, _ = sp.disable()
        self.assertFalse(ok)
        self.assertEqual(sp.read(), external)
        self.assertTrue(sp.backup_path.exists())

    def test_system_proxy_backup_is_refreshed_after_restore(self):
        patcher = patch("app.winproxy.IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)
        sp = SystemProxy(self.settings)
        sp.backup_path = self.root / "proxy_backup.json"
        sp.emu_path = self.root / "system_proxy.json"

        original = {"ProxyEnable": 1, "ProxyServer": "http=old.example:8080",
                    "ProxyOverride": "localhost", "AutoConfigURL": ""}
        sp.emu_path.write_text(json.dumps(original), encoding="utf-8")
        ok, _ = sp.apply(Proxy("5.5.5.5", 8080, "http"))
        self.assertTrue(ok)
        self.assertTrue(sp.backup_path.exists())
        ok, _ = sp.disable()
        self.assertTrue(ok)
        self.assertEqual(sp.read(), original)
        self.assertFalse(sp.backup_path.exists())

        # Следующий цикл должен сохранить уже новые исходные настройки.
        newer = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "<local>",
                 "AutoConfigURL": "https://pac.example/proxy.pac"}
        sp.emu_path.write_text(json.dumps(newer), encoding="utf-8")
        ok, _ = sp.apply(Proxy("6.6.6.6", 3128, "http"))
        self.assertTrue(ok)
        sp.disable()
        self.assertEqual(sp.read(), newer)

    def test_rotation_uses_local_gateway_even_if_legacy_system_proxy_option_is_disabled(self):
        self._fill()
        self.settings.set("windows.apply_system_proxy", False)
        gateway = LocalProxyGateway(port=0)
        self.addCleanup(gateway.stop)
        messages = []
        rot = Rotator(self.store, self.settings, gateway,
                      lambda kind, **data: messages.append((kind, data)))
        self.assertTrue(rot.activate(self.store.alive()[0]))
        self.assertIsNotNone(rot.active)
        self.assertTrue(gateway.running)
        rot.deactivate()
        self.assertIsNone(rot.active)
        self.assertIsNone(gateway.get_upstream())
        self.assertTrue(gateway.running)

    def test_proxy_server_string(self):
        self.assertEqual(proxy_server_string(Proxy("1.2.3.4", 8080, "http")), "http=1.2.3.4:8080;https=1.2.3.4:8080")
        self.assertIn("socks5=", proxy_server_string(Proxy("1.2.3.4", 1080, "socks5")))


@unittest.skipUnless(os.environ.get("PS_NET_TESTS"), "сетевые тесты выключены (PS_NET_TESTS=1)")
class TestLiveNetwork(unittest.TestCase):
    def test_sources_reachable(self):
        from app.fetcher import http_get
        from app.sources import default_sources
        ok = 0
        for s in default_sources()[:8]:
            try:
                data = http_get(s.url, timeout=20)
                items = parse_source_payload(data.decode("utf-8", "replace"), s.kind, s.name, 50)
                if items:
                    ok += 1
            except Exception:
                pass
        self.assertGreaterEqual(ok, 4)

    def test_real_free_proxies(self):
        from app.fetcher import http_get
        st = Settings(path=Path(tempfile.mkdtemp()) / "config.json")
        st.set("checker.workers", 60)
        st.set("checker.timeout_ms", 8000)
        st.set("geo.enabled", False)
        data = http_get("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all")
        proxies = parse_source_payload(data.decode(), "http", "test", 120)
        run_check(proxies, st, my_ip="")
        alive = [p for p in proxies if p.status == ALIVE]
        print(f"\n  Живых из {len(proxies)}: {len(alive)}")
        for p in alive[:5]:
            print(f"   {p.address} {p.latency_ms} мс {p.anonymity} https={p.https_ok}")
        self.assertGreater(len(proxies), 50)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestFetchButtonPolicy(unittest.TestCase):
    def test_fetch_completion_never_starts_proxy_checks_automatically(self):
        import ast
        source = (Path(__file__).resolve().parent.parent / "app" / "ui" / "main.py").read_text("utf-8")
        tree = ast.parse(source)
        handler = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef) and node.name == "_handle")
        fetch_branch = None
        for node in ast.walk(handler):
            if isinstance(node, ast.If):
                branches = [(node.test, node.body)] + [
                    (item.test, item.body) for item in node.orelse if isinstance(item, ast.If)
                ]
                for condition, body in branches:
                    if isinstance(condition, ast.Compare) and isinstance(condition.left, ast.Name) and condition.left.id == "k":
                        if any(isinstance(op, ast.Eq) for op in condition.ops) and any(
                            isinstance(value, ast.Constant) and value.value == "fetch_done"
                            for value in condition.comparators
                        ):
                            fetch_branch = body
                            break
            if fetch_branch is not None:
                break
        self.assertIsNotNone(fetch_branch, "fetch_done handler branch must exist")
        calls = [node for statement in fetch_branch for node in ast.walk(statement)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                 and node.func.attr == "_start_check"]
        self.assertEqual(calls, [], "Finding proxies must not launch proxy checks automatically")


class TestGatewayStartupPolicy(unittest.TestCase):
    def test_core_does_not_bind_local_proxy_ports_during_application_startup(self):
        import ast
        source = (Path(__file__).resolve().parent.parent / "app" / "core.py").read_text("utf-8")
        tree = ast.parse(source)
        core_class = next(node for node in tree.body
                          if isinstance(node, ast.ClassDef) and node.name == "Core")
        init = next(node for node in core_class.body
                    if isinstance(node, ast.FunctionDef) and node.name == "__init__")
        gateway_starts = [node for node in ast.walk(init)
                          if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                          and node.func.attr == "start"
                          and isinstance(node.func.value, ast.Attribute)
                          and node.func.value.attr == "gateway"]
        self.assertEqual(gateway_starts, [],
                         "Local HTTP/SOCKS listeners must start only when proxy features are enabled")


    def test_enabling_browser_integration_starts_gateway_on_demand(self):
        class Gateway:
            running = False
            def start(self, upstream):
                self.running = True
                return True, "gateway started"

        class Bridge:
            server = None
            def start(self):
                self.server = object()
                return True, "bridge started"

        core = Core.__new__(Core)
        core.gateway = Gateway()
        core.browser_bridge = Bridge()
        core.rotator = SimpleNamespace(active=None)
        core.browser_proxy_enabled = False
        core.events = []
        core.emit = lambda kind, **data: core.events.append((kind, data))

        self.assertTrue(core.configure_browser_proxy(True))
        self.assertTrue(core.gateway.running)
        self.assertTrue(core.browser_proxy_enabled)


class TestConservativeNetworkPolicy(unittest.TestCase):
    def test_existing_profiles_are_migrated_to_conservative_scan_defaults(self):
        root = Path(tempfile.mkdtemp())
        path = root / "config.json"
        path.write_text(json.dumps({
            "checker": {"workers": 8, "auto_detect_type": True},
            "fetch": {"auto_check": True},
        }), encoding="utf-8")
        settings = Settings(path=path)
        self.assertEqual(settings.get("checker.workers"), 1)
        self.assertFalse(settings.get("checker.auto_detect_type"))
        self.assertFalse(settings.get("fetch.auto_check"))
        self.assertFalse(settings.get("rotation.require_https"))
        self.assertEqual(settings.get("network_safety_profile_version"), 3)

    def test_fetcher_uses_system_proxy_and_identifies_itself(self):
        from app.fetcher import UA
        class Response(io.BytesIO):
            headers = {"Content-Encoding": ""}
            def __enter__(self): return self
            def __exit__(self, *args): self.close()
        class Opener:
            def open(self, request, timeout=0): return Response(b"1.2.3.4:8080\\n")
        with patch("app.fetcher.urllib.request.build_opener", return_value=Opener()) as build:
            self.assertEqual(http_get("https://example.test/list"), b"1.2.3.4:8080\\n")
            build.assert_called_once_with()
        self.assertTrue(UA.startswith("ProxySwitcherNG/"))

    def test_source_download_concurrency_is_one_even_if_more_requested(self):
        from app.fetcher import FetchJob
        job = FetchJob([], None, None, lambda event: None, threads=8)
        self.assertEqual(job.threads, 1)

    def test_geo_queue_rejects_private_and_non_ip_values(self):
        from app.geo import GeoResolver
        root = Path(tempfile.mkdtemp())
        settings = Settings(path=root / "config.json")
        resolver = GeoResolver(SimpleNamespace(all=lambda: []), settings, cache_path=root / "geo.json")
        for value in ("127.0.0.1", "192.168.1.10", "10.0.0.5", "localhost"):
            resolver.enqueue(value)
        self.assertEqual(resolver._pending, {})
        resolver.enqueue("8.8.8.8")
        self.assertIn("8.8.8.8", resolver._pending)

    def test_checker_worker_pool_is_hard_capped_at_two(self):
        settings = SimpleNamespace(get=lambda key, default=None: 99 if key == "checker.workers" else default)
        proxies = [Proxy(f"192.0.2.{i}", 8080, "http") for i in range(1, 5)]
        job = CheckJob(proxies, settings, lambda event: None)
        with patch("app.checker.threading.Thread") as thread:
            job.start()
        self.assertEqual(thread.call_count, 3)  # two workers plus the completion waiter

    def test_startup_does_not_launch_external_ip_detection(self):
        source = (Path(__file__).resolve().parent.parent / "app" / "core.py").read_text("utf-8")
        self.assertNotIn("self.detect_my_ip_async()", source)
        self.assertNotIn("def detect_my_ip_async", source)


class TestPortableBuildPolicy(unittest.TestCase):
    def test_build_uses_checked_in_minimal_spec_and_separate_output_dirs(self):
        root = Path(__file__).resolve().parent.parent
        build = (root / "build.bat").read_text("utf-8-sig")
        spec = (root / "ProxySwitcherNG.spec").read_text("utf-8")
        self.assertIn("ProxySwitcherNG.spec", build)
        self.assertIn("dist_portable_audit", build)
        self.assertNotIn("--collect-all", build)
        self.assertNotIn("del /q ProxySwitcherNG.spec", build)
        self.assertIn("hiddenimports = ['pystray._win32']", spec)
        self.assertIn("collect_data_files('customtkinter')", spec)
        self.assertIn("upx=False", spec)
        self.assertNotIn("collect_all(", spec)


class TestHttpsActivationPolicy(unittest.TestCase):
    def test_http_only_proxy_is_not_activated_when_https_is_required(self):
        settings = Settings(path=Path(tempfile.mkdtemp()) / "config.json")
        settings.set("rotation.require_https", True)
        gateway = LocalProxyGateway(port=0, socks_port=0)
        self.addCleanup(gateway.stop)
        proxy = Proxy("192.0.2.90", 8080, "http")
        proxy.status = ALIVE
        proxy.https_ok = False
        rotator = Rotator(ProxyStore(), settings, gateway, lambda *args, **kwargs: None)

        self.assertFalse(rotator.activate(proxy))
        self.assertIsNone(gateway.get_upstream())

    def test_existing_profile_migration_restores_legacy_connection_behavior(self):
        path = Path(tempfile.mkdtemp()) / "config.json"
        path.write_text(json.dumps({
            "network_safety_profile_version": 2,
            "rotation": {"require_https": True},
        }), encoding="utf-8")
        settings = Settings(path=path)
        self.assertFalse(settings.get("rotation.require_https"))
        self.assertEqual(settings.get("network_safety_profile_version"), 3)

    def test_http_proxy_activates_by_default_without_https_connect(self):
        settings = Settings(path=Path(tempfile.mkdtemp()) / "config.json")
        self.assertFalse(settings.get("rotation.require_https"))
        gateway = LocalProxyGateway(port=0, socks_port=0)
        self.addCleanup(gateway.stop)
        proxy = Proxy("192.0.2.91", 8080, "http")
        proxy.status = ALIVE
        proxy.latency_ms = 100
        proxy.https_ok = False
        rotator = Rotator(ProxyStore(), settings, gateway, lambda *args, **kwargs: None)

        self.assertTrue(rotator.activate(proxy))
        self.assertIs(gateway.get_upstream(), proxy)
        self.assertTrue(rotator.deactivate())


class TestCheckCompletionRefreshPolicy(unittest.TestCase):
    def test_unfiltered_all_view_uses_incremental_refresh(self):
        from app.ui.main import MainWindow
        ui = MainWindow.__new__(MainWindow)
        calls = []
        ui.folder = "all"
        ui.hide_dead_var = SimpleNamespace(get=lambda: False)
        ui.search_var = SimpleNamespace(get=lambda: "")
        ui.table = SimpleNamespace(
            update_row=lambda proxy: calls.append("row"),
            resort=lambda: calls.append("resort"),
        )
        ui._pending_check_rows = {"proxy": Proxy("192.0.2.55", 8080)}
        ui._update_counts = lambda: calls.append("counts")
        ui._update_folder_buttons = lambda: calls.append("folders")
        ui.refresh_view = lambda: calls.append("full_rebuild")
        ui._finish_check_refresh()
        self.assertEqual(calls, ["row", "resort", "counts", "folders"])
        self.assertEqual(ui._pending_check_rows, {})

    def test_filtered_view_rebuilds_to_remove_nonmatching_rows(self):
        from app.ui.main import MainWindow
        ui = MainWindow.__new__(MainWindow)
        calls = []
        ui.folder = "alive"
        ui.hide_dead_var = SimpleNamespace(get=lambda: False)
        ui.search_var = SimpleNamespace(get=lambda: "")
        ui._pending_check_rows = {}
        ui.refresh_view = lambda: calls.append("full_rebuild")
        ui._finish_check_refresh()
        self.assertEqual(calls, ["full_rebuild"])
