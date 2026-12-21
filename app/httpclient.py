"""Низкоуровневый HTTP-клиент с поддержкой прокси.

Зачем свой, а не requests/urllib:
  * нужен точный контроль над заголовками (проверка анонимности);
  * нужен CONNECT + TLS «руками» для проверки HTTPS-туннеля;
  * нужны SOCKS4/5 и прокси с авторизацией;
  * ноль внешних зависимостей.
"""
from __future__ import annotations

import base64
import gzip
import json as _json
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit, urljoin

from . import socks

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 512 * 1024


class ProxyError(Exception):
    """Ошибка соединения/протокола прокси."""


@dataclass
class Response:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: int = 0
    url: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        return _json.loads(self.text)


class _Reader:
    """Буферизованное чтение из сокета с общим дедлайном."""

    def __init__(self, sock: socket.socket, deadline: float):
        self.sock = sock
        self.deadline = deadline
        self.buf = b""

    def _tick(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise ProxyError("Таймаут ожидания ответа")
        self.sock.settimeout(left)

    def read(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            if self.buf:
                take, self.buf = self.buf[: n - len(out)], self.buf[n - len(out):]
                out += take
                continue
            self._tick()
            chunk = self.sock.recv(min(65536, n - len(out)))
            if not chunk:
                break
            out += chunk
        return out

    def fill(self) -> bool:
        self._tick()
        chunk = self.sock.recv(65536)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def read_until(self, marker: bytes, limit: int) -> bytes:
        while marker not in self.buf:
            if len(self.buf) > limit:
                raise ProxyError("Слишком большие заголовки")
            if not self.fill():
                raise ProxyError("Соединение закрыто до конца заголовков")
        head, _, rest = self.buf.partition(marker)
        self.buf = rest
        return head + marker

    def read_line(self, limit: int = 8192) -> bytes:
        return self.read_until(b"\n", limit)


def _proxy_auth_header(proxy) -> dict:
    if not proxy.username:
        return {}
    raw = f"{proxy.username}:{proxy.password}".encode()
    return {"Proxy-Authorization": "Basic " + base64.b64encode(raw).decode()}


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def open_tunnel(proxy, host: str, port: int, timeout: float, tls: bool = False,
                verify_tls: bool = True) -> socket.socket:
    """Соединение с host:port через прокси (SOCKS / HTTP CONNECT / direct)."""
    if proxy is None:
        sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            sock = _ssl_context(verify_tls).wrap_socket(sock, server_hostname=host)
        return sock

    deadline = time.monotonic() + timeout
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as e:
        raise ProxyError(f"Не удалось подключиться: {e.strerror or e}") from e
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass

    try:
        if proxy.scheme in ("socks4", "socks5"):
            socks.handshake(sock, host, port, proxy.scheme, proxy.username, proxy.password)
        else:
            if proxy.scheme == "https":  # TLS до самого прокси
                sock = _ssl_context(verify_tls).wrap_socket(sock, server_hostname=proxy.host)
                sock.settimeout(max(0.1, deadline - time.monotonic()))
            if tls:
                reader = _Reader(sock, deadline)
                req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                for k, v in _proxy_auth_header(proxy).items():
                    req += f"{k}: {v}\r\n"
                req += "User-Agent: " + DEFAULT_UA + "\r\n\r\n"
                sock.sendall(req.encode())
                head = reader.read_until(b"\r\n\r\n", MAX_HEADER_BYTES).decode("latin-1")
                line = head.split("\r\n")[0]
                parts = line.split(" ", 2)
                code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                if code != 200:
                    raise ProxyError(f"CONNECT отклонён ({code or 'нет ответа'})")
        if tls:
            sock = _ssl_context(verify_tls).wrap_socket(sock, server_hostname=host)
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        return sock
    except ssl.SSLError as e:
        sock.close()
        raise ProxyError(f"Ошибка TLS: {getattr(e, 'reason', None) or e}") from e
    except socks.SocksError as e:
        sock.close()
        raise ProxyError(str(e)) from e
    except socket.timeout as e:
        sock.close()
        raise ProxyError("Таймаут соединения") from e
    except OSError as e:
        sock.close()
        raise ProxyError(f"Сетевая ошибка: {e}") from e
    except ProxyError:
        sock.close()
        raise
    except Exception as e:
        sock.close()
        raise ProxyError(f"{type(e).__name__}: {e}") from e


def _parse_headers(raw: str) -> dict:
    headers = {}
    for line in raw.split("\r\n")[1:]:
        if not line or ":" not in line:
            continue
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return headers


def _read_body(reader: _Reader, status: int, headers: dict, method: str,
               max_bytes: int) -> bytes:
    if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
        return b""
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = b""
        while True:
            line = reader.read_line().strip()
            try:
                size = int(line.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                # трейлеры
                while True:
                    ln = reader.read_line()
                    if ln in (b"\r\n", b"\n", b""):
                        break
                break
            body += reader.read(size)
            reader.read(2)
            if len(body) >= max_bytes:
                break
        return body[:max_bytes]
    if "content-length" in headers:
        try:
            n = min(int(headers["content-length"]), max_bytes)
        except ValueError:
            n = max_bytes
        return reader.read(n)
    body = reader.buf
    reader.buf = b""
    while len(body) < max_bytes:
        try:
            if not reader.fill():
                break
        except (ProxyError, OSError):
            break
        body += reader.buf
        reader.buf = b""
    return body[:max_bytes]


def _decompress(body: bytes, headers: dict, max_bytes: int) -> bytes:
    """Распаковывает ответ с жёстким лимитом против gzip/deflate zip-bomb."""
    enc = headers.get("content-encoding", "").lower().strip()
    if enc not in ("gzip", "deflate"):
        return body
    modes = (16 + zlib.MAX_WBITS,) if enc == "gzip" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    last_error = None
    for mode in modes:
        try:
            dec = zlib.decompressobj(mode)
            out = dec.decompress(body, max_bytes + 1)
            if len(out) > max_bytes or dec.unconsumed_tail:
                raise ValueError(f"Распакованный ответ превышает лимит {max_bytes} байт")
            out += dec.flush(max_bytes + 1 - len(out))
            if len(out) > max_bytes:
                raise ValueError(f"Распакованный ответ превышает лимит {max_bytes} байт")
            if not dec.eof:
                raise ValueError("Неполный сжатый HTTP-ответ")
            return out
        except ValueError:
            raise
        except zlib.error as exc:
            last_error = exc
    raise ValueError(f"Некорректный {enc}-ответ: {last_error}")


def fetch(proxy, url: str, method: str = "GET", timeout: float = 12.0,
          headers: Optional[dict] = None, body: Optional[bytes] = None,
          max_redirects: int = 3, max_bytes: int = MAX_BODY_BYTES,
          verify_tls: bool = True, keep_alive: bool = False) -> Response:
    """HTTP(S)-запрос через прокси (proxy=None — напрямую)."""
    started = time.monotonic()
    current = url
    last_error = ""
    for _hop in range(max_redirects + 1):
        parts = urlsplit(current)
        tls = parts.scheme == "https"
        host = parts.hostname or ""
        port = parts.port or (443 if tls else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        sock = None
        try:
            sock = open_tunnel(proxy, host, port, timeout, tls=tls, verify_tls=verify_tls)
            deadline = time.monotonic() + timeout
            reader = _Reader(sock, deadline)
            use_absolute = proxy is not None and proxy.scheme in ("http", "https") and not tls
            target = current if use_absolute else path
            hdrs = {
                "Host": parts.netloc,
                "User-Agent": DEFAULT_UA,
                "Accept": "*/*",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "close",
            }
            if proxy is not None and not proxy.is_socks:
                hdrs.update(_proxy_auth_header(proxy))
            if body is not None:
                hdrs["Content-Length"] = str(len(body))
                hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
            if headers:
                hdrs.update(headers)
            req = f"{method} {target} HTTP/1.1\r\n"
            req += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            sock.sendall(req.encode("latin-1", "replace"))
            if body:
                sock.sendall(body)
            head = reader.read_until(b"\r\n\r\n", MAX_HEADER_BYTES).decode("latin-1")
            status_line = head.split("\r\n")[0]
            bits = status_line.split(" ", 2)
            if len(bits) < 2 or not bits[1].isdigit():
                raise ProxyError("Некорректный ответ сервера")
            status = int(bits[1])
            resp_headers = _parse_headers(head)
            data = _read_body(reader, status, resp_headers, method, max_bytes)
            data = _decompress(data, resp_headers, max_bytes)
            elapsed = int((time.monotonic() - started) * 1000)
            if status in (301, 302, 303, 307, 308) and "location" in resp_headers and _hop < max_redirects:
                current = urljoin(current, resp_headers["location"])
                if not current.startswith("http"):
                    raise ProxyError("Некорректный редирект")
                continue
            return Response(status=status, headers=resp_headers, body=data,
                            elapsed_ms=elapsed, url=current)
        except (ProxyError, socks.SocksError, OSError, ssl.SSLError, ValueError) as e:
            last_error = str(e) or type(e).__name__
            return Response(elapsed_ms=int((time.monotonic() - started) * 1000),
                            url=current, error=last_error)
        finally:
            if sock is not None and not keep_alive:
                try:
                    sock.close()
                except OSError:
                    pass
    return Response(elapsed_ms=int((time.monotonic() - started) * 1000), url=current,
                    error=last_error or "Слишком много редиректов")


def probe_connect(proxy, host: str, port: int, timeout: float, verify_tls: bool = True) -> tuple[bool, str, int]:
    """Проверка HTTPS-туннеля: CONNECT + TLS-рукопожатие."""
    t0 = time.monotonic()
    try:
        sock = open_tunnel(proxy, host, port, timeout, tls=True, verify_tls=verify_tls)
        sock.close()
        return True, "", int((time.monotonic() - t0) * 1000)
    except Exception as e:
        return False, str(e), int((time.monotonic() - t0) * 1000)
