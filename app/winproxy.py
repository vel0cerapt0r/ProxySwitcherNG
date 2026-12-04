"""Переключение системного прокси Windows (WinINET).

Что делаем:
  * пишем ProxyEnable / ProxyServer / ProxyOverride в реестр текущего пользователя;
  * обновляем бинарные DefaultConnectionSettings (их читают IE и часть старых программ);
  * убираем PAC-скрипт (AutoConfigURL), иначе он перебивает ручной прокси;
  * вызываем InternetSetOption(SETTINGS_CHANGED / REFRESH) — Chrome, Edge и большинство
    программ подхватывают настройки сразу, без перезапуска;
  * запоминаем исходные настройки и возвращаем их при выключении/выходе.

На не-Windows работает «эмуляция»: состояние пишется в файл, реестр не трогается.
Это позволяет запускать и отлаживать приложение на Linux/macOS.
"""
from __future__ import annotations

import json
import struct
import sys
import time
from pathlib import Path
from typing import Optional

from .config import data_dir
from .models import Proxy

IS_WINDOWS = sys.platform == "win32"
KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
CONN_KEY = KEY + r"\Connections"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37


def _winreg():
    import winreg  # noqa: WPS433 (импорт только на Windows)
    return winreg


def proxy_server_string(p: Proxy) -> str:
    """Формат строки ProxyServer для WinINET/Chromium."""
    addr = f"{p.host}:{p.port}"
    if p.scheme == "socks5":
        return f"socks={addr};socks5={addr}"
    if p.scheme == "socks4":
        return f"socks={addr};socks4={addr}"
    return f"http={addr};https={addr}"


class SystemProxy:
    def __init__(self, settings):
        self.settings = settings
        self.backup_path = data_dir() / "proxy_backup.json"
        self.emu_path = data_dir() / "system_proxy_emulation.json"
        self.active: Optional[Proxy] = None
        self.last_error = ""

    # ---------- чтение ----------
    def read(self) -> dict:
        if not IS_WINDOWS:
            try:
                return json.loads(self.emu_path.read_text("utf-8"))
            except Exception:
                return {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "", "AutoConfigURL": ""}
        reg = _winreg()
        out = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "", "AutoConfigURL": ""}
        try:
            with reg.OpenKey(reg.HKEY_CURRENT_USER, KEY, 0, reg.KEY_READ) as k:
                for name in out:
                    try:
                        out[name] = reg.QueryValueEx(k, name)[0]
                    except FileNotFoundError:
                        out[name] = 0 if name == "ProxyEnable" else ""
        except OSError as e:
            self.last_error = str(e)
        return out

    def is_enabled(self) -> bool:
        return bool(self.read().get("ProxyEnable"))

    # ---------- запись ----------
    def _write(self, enable: bool, server: str, override: str, pac: str = "") -> None:
        if not IS_WINDOWS:
            self.emu_path.write_text(json.dumps({
                "ProxyEnable": int(enable), "ProxyServer": server,
                "ProxyOverride": override, "AutoConfigURL": pac,
            }, ensure_ascii=False), "utf-8")
            return
        reg = _winreg()
        with reg.CreateKey(reg.HKEY_CURRENT_USER, KEY) as k:
            reg.SetValueEx(k, "ProxyEnable", 0, reg.REG_DWORD, 1 if enable else 0)
            reg.SetValueEx(k, "ProxyServer", 0, reg.REG_SZ, server or "")
            reg.SetValueEx(k, "ProxyOverride", 0, reg.REG_SZ, override or "")
            if pac:
                reg.SetValueEx(k, "AutoConfigURL", 0, reg.REG_SZ, pac)
            else:
                try:
                    reg.DeleteValue(k, "AutoConfigURL")
                except FileNotFoundError:
                    pass
        self._patch_connection_settings(enable, server, override, pac)
        self._notify_windows()

    def _patch_connection_settings(self, enable: bool, server: str, override: str, pac: str) -> None:
        """Пересобирает DefaultConnectionSettings — их читает IE/WinINET напрямую."""
        reg = _winreg()
        flags = (2 if enable else 1) | (4 if pac else 0)
        for name in ("DefaultConnectionSettings", "SavedLegacySettings"):
            try:
                with reg.OpenKey(reg.HKEY_CURRENT_USER, CONN_KEY, 0,
                                 reg.KEY_READ | reg.KEY_WRITE) as k:
                    try:
                        blob, _typ = reg.QueryValueEx(k, name)
                    except FileNotFoundError:
                        continue
                    new = _rebuild_blob(bytes(blob), flags, server, override, pac)
                    if new:
                        reg.SetValueEx(k, name, 0, reg.REG_BINARY, new)
            except OSError:
                continue

    @staticmethod
    def _notify_windows() -> None:
        try:
            import ctypes
            wininet = ctypes.windll.wininet  # type: ignore[attr-defined]
            wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        except Exception:
            pass

    # ---------- публичный API ----------
    def backup_original(self) -> None:
        if self.backup_path.exists():
            return
        try:
            self.backup_path.write_text(json.dumps(self.read(), ensure_ascii=False), "utf-8")
        except OSError:
            pass

    def recover_stale_backup(self) -> bool:
        """Восстанавливает WinINET после аварийного завершения прошлого сеанса."""
        if not self.backup_path.exists():
            return False
        try:
            original = json.loads(self.backup_path.read_text("utf-8"))
            self._write(bool(original.get("ProxyEnable")), original.get("ProxyServer", ""),
                        original.get("ProxyOverride", ""), original.get("AutoConfigURL", ""))
            self.forget_backup()
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def apply_gateway(self, host: str, port: int) -> tuple[bool, str]:
        """Направляет системный HTTP/HTTPS-трафик в локальный шлюз приложения."""
        self.backup_original()
        server = f"http={host}:{int(port)};https={host}:{int(port)}"
        override = self.settings.get("windows.bypass_list", "<local>")
        if not self.settings.get("windows.bypass_local", True):
            override = ";".join(x for x in override.split(";") if x != "<local>")
        try:
            self._write(True, server, override, "")
            actual = self.read()
            if not bool(actual.get("ProxyEnable")) or str(actual.get("ProxyServer", "")).strip().lower() != server.lower():
                raise RuntimeError(
                    "Windows не подтвердила локальный шлюз: "
                    f"ProxyEnable={actual.get('ProxyEnable')!r}, ProxyServer={actual.get('ProxyServer')!r}"
                )
            self.last_error = ""
            return True, f"Системный прокси направлен на локальный шлюз {host}:{port}"
        except Exception as exc:
            self.last_error = str(exc)
            try:
                if self.backup_path.exists():
                    original = json.loads(self.backup_path.read_text("utf-8"))
                    self._write(bool(original.get("ProxyEnable")), original.get("ProxyServer", ""),
                                original.get("ProxyOverride", ""), original.get("AutoConfigURL", ""))
                    restored = self.read()
                    if (bool(restored.get("ProxyEnable")) == bool(original.get("ProxyEnable"))
                            and str(restored.get("ProxyServer", "")) == str(original.get("ProxyServer", ""))):
                        self.forget_backup()
            except Exception:
                pass
            return False, f"Не удалось подключить системный прокси к локальному шлюзу: {exc}"

    def apply(self, p: Proxy) -> tuple[bool, str]:
        """Включает системный прокси на указанный сервер."""
        self.backup_original()
        server = proxy_server_string(p)
        override = self.settings.get("windows.bypass_list", "<local>")
        if not self.settings.get("windows.bypass_local", True):
            override = ";".join(x for x in override.split(";") if x != "<local>")
        pac = "" if self.settings.get("windows.clear_pac", True) else self.read().get("AutoConfigURL", "")
        try:
            self._write(True, server, override, pac)
            # Запись в реестр ещё не означает, что Windows приняла настройки.
            # Перечитываем их после уведомления WinINET и сверяем оба ключевых поля.
            actual = self.read()
            actual_server = str(actual.get("ProxyServer", "")).strip().lower()
            if not bool(actual.get("ProxyEnable")) or actual_server != server.strip().lower():
                raise RuntimeError(
                    "Windows не сохранила системный прокси. "
                    f"Ожидалось ProxyEnable=1 и ProxyServer={server!r}, "
                    f"получено ProxyEnable={actual.get('ProxyEnable')!r}, "
                    f"ProxyServer={actual.get('ProxyServer')!r}. "
                    "Возможно, настройки блокирует системная политика или защитное ПО."
                )
            self.active = p
            self.last_error = ""
            return True, f"Системный прокси подтверждён Windows: {server}"
        except Exception as e:
            self.active = None
            self.last_error = str(e)
            # При неудачной активации пытаемся вернуть исходные настройки.
            try:
                if self.backup_path.exists():
                    original = json.loads(self.backup_path.read_text("utf-8"))
                    self._write(bool(original.get("ProxyEnable")), original.get("ProxyServer", ""),
                                original.get("ProxyOverride", ""), original.get("AutoConfigURL", ""))
                    restored = self.read()
                    if (bool(restored.get("ProxyEnable")) == bool(original.get("ProxyEnable"))
                            and str(restored.get("ProxyServer", "")) == str(original.get("ProxyServer", ""))):
                        self.forget_backup()
            except Exception:
                pass
            return False, f"Не удалось подтвердить системный прокси: {e}"

    def disable(self) -> tuple[bool, str]:
        try:
            if self.settings.get("windows.restore_on_exit", True) and self.backup_path.exists():
                orig = json.loads(self.backup_path.read_text("utf-8"))
                self._write(bool(orig.get("ProxyEnable")), orig.get("ProxyServer", ""),
                            orig.get("ProxyOverride", ""), orig.get("AutoConfigURL", ""))
            else:
                cur = self.read()
                self._write(False, cur.get("ProxyServer", ""), cur.get("ProxyOverride", ""),
                            cur.get("AutoConfigURL", ""))
                orig = {"ProxyEnable": 0, "ProxyServer": cur.get("ProxyServer", "")}
            actual = self.read()
            if bool(actual.get("ProxyEnable")) != bool(orig.get("ProxyEnable")):
                raise RuntimeError(
                    "Windows не подтвердила отключение/восстановление системного прокси: "
                    f"ProxyEnable={actual.get('ProxyEnable')!r}"
                )
            if str(actual.get("ProxyServer", "")) != str(orig.get("ProxyServer", "")):
                raise RuntimeError("Windows не восстановила исходный адрес системного прокси")
            self.active = None
            # Резервная копия относится только к одному циклу включения.
            # Удаляем её после успешного восстановления, чтобы следующий запуск
            # не восстановил устаревшие параметры из предыдущего сеанса.
            self.forget_backup()
            return True, "Прокси выключен, настройки восстановлены"
        except Exception as e:
            self.last_error = str(e)
            return False, f"Не удалось выключить прокси: {e}"

    def forget_backup(self) -> None:
        try:
            self.backup_path.unlink(missing_ok=True)
        except OSError:
            pass


def _rebuild_blob(blob: bytes, flags: int, server: str, override: str, pac: str) -> bytes:
    """Аккуратно пересобирает бинарную структуру настроек соединения."""
    try:
        if len(blob) < 16:
            return b""
        counter = struct.unpack_from("<I", blob, 0)[0]
        pos = 12
        parts = []
        for _ in range(3):
            if pos + 4 > len(blob):
                return b""
            (ln,) = struct.unpack_from("<I", blob, pos)
            pos += 4
            if ln > 4096 or pos + ln > len(blob):
                return b""
            parts.append(blob[pos:pos + ln])
            pos += ln
        tail = blob[pos:]
        # структура: counter(4) unknown(4) flags(4), затем 3 строки с префиксом длины
        out = struct.pack("<I", counter + 1) + blob[4:8] + struct.pack("<I", flags)
        for value in (server, override, pac):
            raw = value.encode("utf-8")
            out += struct.pack("<I", len(raw)) + raw
        return out + tail
    except Exception:
        return b""


def set_start_with_windows(enabled: bool, app_name: str = "ProxySwitcherNG") -> tuple[bool, str]:
    """Автозапуск приложения при входе в Windows."""
    if not IS_WINDOWS:
        return False, "Автозапуск доступен только в Windows"
    reg = _winreg()
    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}"'
    else:
        py = Path(sys.executable)
        pyw = py.with_name("pythonw.exe")
        exe = pyw if pyw.exists() else py
        script = Path(__file__).resolve().parent.parent / "run.py"
        cmd = f'"{exe}" "{script}"'
    try:
        with reg.CreateKey(reg.HKEY_CURRENT_USER, RUN_KEY) as k:
            if enabled:
                reg.SetValueEx(k, app_name, 0, reg.REG_SZ, cmd)
            else:
                try:
                    reg.DeleteValue(k, app_name)
                except FileNotFoundError:
                    pass
        return True, "Автозапуск обновлён"
    except Exception as e:
        return False, str(e)


def describe_current(sp: SystemProxy) -> str:
    st = sp.read()
    if not st.get("ProxyEnable"):
        return "Системный прокси выключен"
    return f"Системный прокси: {st.get('ProxyServer', '')}"
