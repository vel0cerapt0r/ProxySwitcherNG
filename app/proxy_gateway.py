"""Локальный HTTP proxy-шлюз для расширений браузера.

Слушает только loopback (127.0.0.1), не меняет настройки Windows и не
перехватывает трафик других приложений. Upstream может быть HTTP(S) или SOCKS.
"""
from __future__ import annotations

import base64
import select
import socket
import socketserver
import ssl
import threading
from urllib.parse import urlsplit

from . import socks


MAX_HEADER = 32768
DEFAULT_TIMEOUT = 20.0
RELAY_IDLE_TIMEOUT = 180.0


def _read_headers(sock: socket.socket, initial: bytes = b"") -> tuple[bytes, bytes]:
    data = initial
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_HEADER:
            raise ValueError("HTTP-заголовки слишком большие")
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Соединение закрыто до конца HTTP-заголовков")
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head + b"\r\n\r\n", rest


def _parse_head(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = raw.decode("latin-1").split("\r\n")
    if not lines or len(lines[0].split()) < 3:
        raise ValueError("Некорректная HTTP-строка запроса")
    headers = []
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
    return lines[0], headers


def _header_value(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return ""


def _proxy_auth(proxy) -> str:
    if not getattr(proxy, "username", ""):
        return ""
    raw = f"{proxy.username}:{proxy.password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _connect_to_proxy(proxy, timeout: float) -> socket.socket:
    conn = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    conn.settimeout(timeout)
    if proxy.scheme == "https":
        try:
            conn = ssl.create_default_context().wrap_socket(conn, server_hostname=proxy.host)
        except Exception:
            conn.close()
            raise
    return conn


def _open_tunnel(upstream, host: str, port: int, timeout: float) -> tuple[socket.socket, bytes]:
    """Возвращает сырой TCP-туннель к назначению через upstream."""
    if upstream is None:
        return socket.create_connection((host, port), timeout=timeout), b""
    if upstream.scheme in ("socks4", "socks5"):
        return socks.connect(upstream, host, port, timeout), b""

    conn = _connect_to_proxy(upstream, timeout)
    try:
        request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        auth = _proxy_auth(upstream)
        if auth:
            request += f"Proxy-Authorization: {auth}\r\n"
        request += "Connection: keep-alive\r\n\r\n"
        conn.sendall(request.encode("latin-1"))
        head, rest = _read_headers(conn)
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        bits = status_line.split()
        if len(bits) < 2 or bits[1] != "200":
            raise ConnectionError(f"Внешний HTTP-прокси отклонил CONNECT: {status_line}")
        return conn, rest
    except Exception:
        conn.close()
        raise


def _relay(client: socket.socket, upstream: socket.socket,
           client_pending: bytes = b"", upstream_pending: bytes = b"") -> None:
    if client_pending:
        upstream.sendall(client_pending)
    if upstream_pending:
        client.sendall(upstream_pending)
    sockets = [client, upstream]
    while True:
        readable, _, exceptional = select.select(sockets, [], sockets, RELAY_IDLE_TIMEOUT)
        if exceptional or not readable:
            return
        for source in readable:
            target = upstream if source is client else client
            data = source.recv(65536)
            if not data:
                return
            target.sendall(data)


class _GatewayTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, gateway, handler_cls=None):
        self.gateway = gateway
        self._slots = threading.BoundedSemaphore(64)
        super().__init__(address, handler_cls or _GatewayHandler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _GatewayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(DEFAULT_TIMEOUT)
        upstream_sock = None
        try:
            head, pending = _read_headers(client)
            request_line, headers = _parse_head(head[:-4])
            method, target, version = request_line.split(None, 2)
            proxy = self.server.gateway.get_upstream()

            if method.upper() == "CONNECT":
                host, port = self._host_port(target, 443)
                upstream_sock, upstream_pending = _open_tunnel(
                    proxy, host, port, DEFAULT_TIMEOUT
                )
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n"
                               b"Proxy-Agent: ProxySwitcherNG\r\n\r\n")
                client.settimeout(None)
                upstream_sock.settimeout(None)
                _relay(client, upstream_sock, pending, upstream_pending)
                return

            host, port, absolute_target, origin_target = self._http_target(
                target, headers
            )
            if proxy is not None and proxy.scheme in ("http", "https"):
                upstream_sock = _connect_to_proxy(proxy, DEFAULT_TIMEOUT)
                outgoing_target = absolute_target
                filtered = [(k, v) for k, v in headers
                            if k.lower() not in ("proxy-authorization", "proxy-connection")]
                auth = _proxy_auth(proxy)
                if auth:
                    filtered.append(("Proxy-Authorization", auth))
            else:
                if proxy is not None and proxy.scheme in ("socks4", "socks5"):
                    upstream_sock = socks.connect(proxy, host, port, DEFAULT_TIMEOUT)
                else:
                    upstream_sock = socket.create_connection((host, port), DEFAULT_TIMEOUT)
                outgoing_target = origin_target
                filtered = [(k, v) for k, v in headers
                            if k.lower() not in ("proxy-authorization", "proxy-connection")]

            upgrade = bool(_header_value(headers, "Upgrade")) and (
                "upgrade" in _header_value(headers, "Connection").lower()
            )
            filtered = [(k, v) for k, v in filtered if k.lower() != "connection"]
            outgoing = f"{method} {outgoing_target} {version}\r\n"
            outgoing += "".join(f"{k}: {v}\r\n" for k, v in filtered)
            outgoing += ("Connection: Upgrade\r\n" if upgrade else "Connection: close\r\n")
            outgoing += "\r\n"
            upstream_sock.sendall(outgoing.encode("latin-1", "replace"))
            if pending:
                upstream_sock.sendall(pending)
            client.settimeout(None)
            upstream_sock.settimeout(None)
            _relay(client, upstream_sock)
        except (OSError, ValueError, ConnectionError, ssl.SSLError) as exc:
            try:
                message = str(exc).replace("\r", " ").replace("\n", " ")[:300]
                client.sendall(
                    ("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"
                     "Content-Type: text/plain; charset=utf-8\r\n"
                     f"Content-Length: {len(message.encode('utf-8'))}\r\n\r\n"
                     + message).encode("utf-8", "replace")
                )
            except OSError:
                pass
        finally:
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass

    @staticmethod
    def _host_port(value: str, default_port: int) -> tuple[str, int]:
        parsed = urlsplit("//" + value)
        host = parsed.hostname
        if not host:
            raise ValueError("Не указан адрес назначения")
        return host, parsed.port or default_port

    @classmethod
    def _http_target(cls, target: str, headers: list[tuple[str, str]]):
        parsed = urlsplit(target)
        if parsed.scheme:
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                raise ValueError("Поддерживаются только HTTP-запросы; HTTPS должен идти через CONNECT")
            host = parsed.hostname
            port = parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            return host, port, target, path
        host_header = _header_value(headers, "Host")
        host, port = cls._host_port(host_header, 80)
        return host, port, f"http://{host_header}{target}", target


class _Socks5GatewayHandler(socketserver.BaseRequestHandler):
    """Входящий SOCKS5 CONNECT для Proxifier и других клиентов."""

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            part = sock.recv(count - len(data))
            if not part:
                raise ConnectionError("SOCKS5-клиент закрыл соединение")
            data.extend(part)
        return bytes(data)

    @staticmethod
    def _reply(sock: socket.socket, code: int) -> None:
        sock.sendall(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")

    def handle(self):
        client = self.request
        client.settimeout(DEFAULT_TIMEOUT)
        upstream_sock = None
        try:
            ver, nmethods = self._recv_exact(client, 2)
            methods = self._recv_exact(client, nmethods)
            if ver != 5 or 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")

            ver, command, _reserved, atyp = self._recv_exact(client, 4)
            if ver != 5:
                self._reply(client, 0x01)
                return
            if command != 0x01:
                self._reply(client, 0x07)
                return

            if atyp == 0x01:
                host = socket.inet_ntop(socket.AF_INET, self._recv_exact(client, 4))
            elif atyp == 0x03:
                size = self._recv_exact(client, 1)[0]
                host = self._recv_exact(client, size).decode("idna")
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(client, 16))
            else:
                self._reply(client, 0x08)
                return
            port = int.from_bytes(self._recv_exact(client, 2), "big")
            if not host or not 1 <= port <= 65535:
                self._reply(client, 0x01)
                return

            proxy = self.server.gateway.get_upstream()
            upstream_sock, upstream_pending = _open_tunnel(
                proxy, host, port, DEFAULT_TIMEOUT
            )
            self._reply(client, 0x00)
            client.settimeout(None)
            upstream_sock.settimeout(None)
            _relay(client, upstream_sock, upstream_pending=upstream_pending)
        except (OSError, ValueError, ConnectionError, ssl.SSLError):
            try:
                self._reply(client, 0x01)
            except OSError:
                pass
        finally:
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass



class LocalProxyGateway:
    """Управляет локальным шлюзом. None в upstream означает прямой выход."""

    def __init__(self, port: int = 17890, socks_port: int = 17891, emit=None):
        self.host = "127.0.0.1"
        self.port = int(port)
        self.socks_port = int(socks_port)
        self.emit = emit or (lambda *_args, **_kwargs: None)
        self._lock = threading.RLock()
        self._upstream = None
        self._server = None
        self._thread = None
        self._socks_server = None
        self._socks_thread = None

    @property
    def running(self) -> bool:
        with self._lock:
            return self._server is not None and self._socks_server is not None

    @property
    def socks_address(self) -> str:
        return f"{self.host}:{self.socks_port}"

    def get_upstream(self):
        with self._lock:
            return self._upstream

    def start(self, upstream=None) -> tuple[bool, str]:
        with self._lock:
            if self._server is not None and self._socks_server is not None:
                self._upstream = upstream
                return True, (f"HTTP {self.host}:{self.port}; "
                              f"SOCKS5 {self.host}:{self.socks_port}")
            try:
                server = _GatewayTCPServer((self.host, self.port), self)
            except (OSError, OverflowError, ValueError) as exc:
                return False, f"Не удалось открыть HTTP-порт {self.port}: {exc}"
            try:
                socks_server = _GatewayTCPServer(
                    (self.host, self.socks_port), self, _Socks5GatewayHandler
                )
            except (OSError, OverflowError, ValueError) as exc:
                server.server_close()
                return False, f"Не удалось открыть SOCKS5-порт {self.socks_port}: {exc}"

            self._upstream = upstream
            self._server = server
            self._socks_server = socks_server
            self.port = int(server.server_address[1])
            self.socks_port = int(socks_server.server_address[1])
            self._thread = threading.Thread(
                target=server.serve_forever, name="local-http-proxy-gateway", daemon=True
            )
            self._socks_thread = threading.Thread(
                target=socks_server.serve_forever, name="local-socks5-proxy-gateway", daemon=True
            )
            self._thread.start()
            self._socks_thread.start()
            return True, (f"Локальные шлюзы запущены: HTTP {self.host}:{self.port}; "
                          f"SOCKS5 {self.host}:{self.socks_port}")

    def set_upstream(self, upstream) -> tuple[bool, str]:
        with self._lock:
            if self._server is None:
                return self.start(upstream)
            self._upstream = upstream
            return True, (f"Внешний прокси: {upstream.address}" if upstream
                          else "Шлюз работает напрямую, без внешнего прокси")

    def set_direct(self) -> tuple[bool, str]:
        return self.set_upstream(None)

    def stop(self) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            socks_server, socks_thread = self._socks_server, self._socks_thread
            self._upstream = None
            self._server = None
            self._thread = None
            self._socks_server = None
            self._socks_thread = None
        for item in (server, socks_server):
            if item is not None:
                item.shutdown()
                item.server_close()
        for item in (thread, socks_thread):
            if item is not None:
                item.join(timeout=2.0)
