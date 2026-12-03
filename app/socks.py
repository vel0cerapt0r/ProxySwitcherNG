"""Минимальный клиент SOCKS4 / SOCKS4a / SOCKS5 (RFC 1928, RFC 1929).

Без внешних зависимостей — только socket. Поддерживает логин/пароль для SOCKS5
и удалённое разрешение имён (важно для анонимности: DNS не утекает локально).
"""
from __future__ import annotations

import ipaddress
import socket
import struct


class SocksError(Exception):
    pass


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SocksError("Соединение закрыто SOCKS-сервером")
        buf += chunk
    return buf


def _socks5(sock: socket.socket, host: str, port: int, username: str, password: str) -> None:
    if username:
        sock.sendall(b"\x05\x02\x00\x02")  # no-auth + user/pass
    else:
        sock.sendall(b"\x05\x01\x00")
    ver, method = _recv_exact(sock, 2)
    if ver != 5:
        raise SocksError("Не SOCKS5-сервер")
    if method == 0xFF:
        raise SocksError("Сервер отверг методы авторизации")
    if method == 0x02:
        u, p = username.encode(), password.encode()
        sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        aver, status = _recv_exact(sock, 2)
        if status != 0:
            raise SocksError("Неверный логин/пароль SOCKS5")
    elif method != 0x00:
        raise SocksError(f"Неподдерживаемый метод авторизации: {method}")

    try:
        packed = ipaddress.IPv4Address(host).packed
        req = b"\x05\x01\x00\x01" + packed
    except ValueError:
        hb = host.encode("idna") if host else b""
        if len(hb) > 255:
            raise SocksError("Слишком длинное имя хоста")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
    req += struct.pack("!H", port)
    sock.sendall(req)

    ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if atyp == 0x01:
        _recv_exact(sock, 4)
    elif atyp == 0x03:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln)
    elif atyp == 0x04:
        _recv_exact(sock, 16)
    _recv_exact(sock, 2)
    if rep != 0x00:
        reasons = {
            1: "общая ошибка сервера",
            2: "соединение запрещено правилами",
            3: "сеть недостижима",
            4: "хост недостижим",
            5: "в соединении отказано",
            6: "истёк TTL",
            7: "команда не поддерживается",
            8: "тип адреса не поддерживается",
        }
        raise SocksError("SOCKS5: " + reasons.get(rep, f"код ошибки {rep}"))


def _socks4(sock: socket.socket, host: str, port: int, username: str) -> None:
    try:
        packed = ipaddress.IPv4Address(host).packed
        remote_dns = False
    except ValueError:
        packed = b"\x00\x00\x00\x01"  # SOCKS4a: имя резолвит сам прокси
        remote_dns = True
    req = b"\x04\x01" + struct.pack("!H", port) + packed
    req += (username or "").encode() + b"\x00"
    if remote_dns:
        req += host.encode("idna") + b"\x00"
    sock.sendall(req)
    resp = _recv_exact(sock, 8)
    if resp[0] != 0:
        raise SocksError("Некорректный ответ SOCKS4")
    if resp[1] != 0x5A:
        reasons = {
            0x5B: "запрос отклонён",
            0x5C: "нет identd на клиенте",
            0x5D: "неверный идентификатор пользователя",
        }
        raise SocksError("SOCKS4: " + reasons.get(resp[1], f"код ошибки {resp[1]}"))


def handshake(sock: socket.socket, host: str, port: int, version: str = "socks5",
              username: str = "", password: str = "") -> None:
    """Выполняет SOCKS-рукопожатие на уже подключённом сокете."""
    if version == "socks5":
        _socks5(sock, host, port, username, password)
    elif version == "socks4":
        _socks4(sock, host, port, username)
    else:
        raise SocksError(f"Неизвестная версия SOCKS: {version}")


def connect(proxy, host: str, port: int, timeout: float) -> socket.socket:
    """Открывает TCP-туннель до host:port через SOCKS-прокси."""
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        handshake(sock, host, port, proxy.scheme, proxy.username, proxy.password)
    except Exception:
        sock.close()
        raise
    return sock
