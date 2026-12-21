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

from .config import atomic_write_json, data_dir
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


PRIVATE_NETWORK_BYPASS = (
    "127.*", "10.*",
    *(f"172.{second_octet}.*" for second_octet in range(16, 32)),
    "192.168.*",
)


def proxy_bypass_string(settings) -> str:
    """Preserve configured exclusions and always bypass private LAN ranges."""
    configured = settings.get("windows.bypass_list", "<local>") or ""
    entries = [item.strip() for item in str(configured).split(";") if item.strip()]
    if not settings.get("windows.bypass_local", True):
        entries = [item for item in entries if item.lower() != "<local>"]
    seen = {item.casefold() for item in entries}
    for item in PRIVATE_NETWORK_BYPASS:
        if item.casefold() not in seen:
            entries.append(item)
            seen.add(item.casefold())
    return ";".join(entries)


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
        self.applied_state: Optional[dict] = None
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
    @property
    def session_path(self) -> Path:
        return self.backup_path.with_name("proxy_session.json")

    @staticmethod
    def _valid_restore_state(state) -> bool:
        return (
            isinstance(state, dict)
            and isinstance(state.get("ProxyEnable"), (bool, int))
            and all(isinstance(state.get(key), str)
                    for key in ("ProxyServer", "ProxyOverride", "AutoConfigURL"))
        )

    @staticmethod
    def _state_equals(left: dict, right: dict) -> bool:
        keys = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")
        return all(
            left.get(key, 0 if key == "ProxyEnable" else "")
            == right.get(key, 0 if key == "ProxyEnable" else "")
            for key in keys
        )

    def _matches_state(self, expected: dict) -> bool:
        return self._state_equals(self.read(), expected)

    def _read_session_states(self) -> list[dict]:
        if not self.session_path.is_file():
            return []
        data = json.loads(self.session_path.read_text("utf-8"))
        states = data.get("states") if isinstance(data, dict) and data.get("version") == 1 else None
        if not isinstance(states, list) or not states or not all(
            self._valid_restore_state(state) for state in states
        ):
            raise ValueError("Файл идентификатора сеанса повреждён или имеет неизвестный формат")
        return states

    def _write_session_states(self, states: list[dict]) -> None:
        atomic_write_json(self.session_path, {"version": 1, "states": states})

    def backup_original(self) -> None:
        if self.backup_path.exists():
            return
        try:
            atomic_write_json(self.backup_path, self.read())
        except OSError as exc:
            self.last_error = str(exc)

    def _prepare_owned_write(self, expected: dict) -> None:
        if self.backup_path.exists():
            if self.applied_state is None:
                raise RuntimeError(
                    "Найдена резервная копия предыдущего сеанса без подтверждённого владения. "
                    "Системные настройки не изменены."
                )
            original = json.loads(self.backup_path.read_text("utf-8"))
            if not self._valid_restore_state(original):
                raise ValueError("Резервная копия исходных настроек повреждена")
            states = self._read_session_states()
            if not states or not self._matches_state(self.applied_state):
                raise RuntimeError(
                    "Текущие настройки больше не совпадают с активным состоянием приложения. "
                    "Внешние изменения сохранены."
                )
            states = [self.applied_state.copy(), expected.copy()]
        else:
            if self.session_path.exists():
                self.session_path.unlink()
            self.backup_original()
            if not self.backup_path.is_file():
                raise OSError("Не удалось создать резервную копию исходных настроек")
            original = json.loads(self.backup_path.read_text("utf-8"))
            if not self._valid_restore_state(original):
                raise ValueError("Резервная копия неполная или повреждена")
            states = [expected.copy()]
        self._write_session_states(states)

    def _rollback_failed_write(self, expected: dict) -> None:
        try:
            if not self.backup_path.is_file():
                return
            original = json.loads(self.backup_path.read_text("utf-8"))
            if not self._valid_restore_state(original):
                return
            if self.applied_state is not None and self._matches_state(self.applied_state):
                return
            if self._matches_state(expected) or self._matches_state(original):
                if not self._matches_state(original):
                    self._write(bool(original["ProxyEnable"]), original["ProxyServer"],
                                original["ProxyOverride"], original["AutoConfigURL"])
                if self._matches_state(original):
                    self.active = None
                    self.applied_state = None
                    self.forget_backup()
        except Exception as exc:
            self.last_error += f"; откат не подтверждён: {exc}"

    def recover_stale_backup(self) -> bool:
        """Restore after a crash only when current WinINET state matches a journaled app-owned state."""
        try:
            if not self.backup_path.is_file():
                return False
            original = json.loads(self.backup_path.read_text("utf-8"))
            if not self._valid_restore_state(original):
                raise ValueError("Резервная копия исходных настроек повреждена")
            states = self._read_session_states()
            if not states:
                raise ValueError(
                    "Нет достоверного идентификатора сеанса приложения. "
                    "Старая резервная копия не применяется автоматически."
                )
            current = self.read()
            if self._state_equals(current, original):
                self.forget_backup()
                self.last_error = ""
                return True
            if not any(self._state_equals(current, state) for state in states):
                raise RuntimeError(
                    "Текущие настройки отличаются от всех состояний, применённых приложением. "
                    "Внешние настройки не изменены."
                )
            self._write(bool(original["ProxyEnable"]), original["ProxyServer"],
                        original["ProxyOverride"], original["AutoConfigURL"])
            if not self._matches_state(original):
                raise RuntimeError("Windows не подтвердила полное восстановление исходных настроек")
            self.forget_backup()
            self.last_error = ""
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def apply_gateway(self, host: str, port: int) -> tuple[bool, str]:
        """Направляет системный HTTP/HTTPS-трафик в локальный шлюз приложения."""
        server = f"http={host}:{int(port)};https={host}:{int(port)}"
        override = proxy_bypass_string(self.settings)
        expected = {
            "ProxyEnable": 1, "ProxyServer": server,
            "ProxyOverride": override, "AutoConfigURL": "",
        }
        try:
            self._prepare_owned_write(expected)
            self._write(True, server, override, "")
            if not self._matches_state(expected):
                raise RuntimeError(
                    "Windows не подтвердила полный набор настроек локального шлюза: "
                    f"{self.read()!r}"
                )
            self.applied_state = expected.copy()
            self.last_error = ""
            return True, f"Системный прокси направлен на локальный шлюз {host}:{port}"
        except Exception as exc:
            self.last_error = str(exc)
            self._rollback_failed_write(expected)
            return False, f"Не удалось подключить системный прокси к локальному шлюзу: {exc}"

    def apply(self, p: Proxy) -> tuple[bool, str]:
        """Включает системный прокси на указанный сервер."""
        server = proxy_server_string(p)
        override = proxy_bypass_string(self.settings)
        pac = "" if self.settings.get("windows.clear_pac", True) else self.read().get("AutoConfigURL", "")
        expected = {
            "ProxyEnable": 1, "ProxyServer": server,
            "ProxyOverride": override, "AutoConfigURL": pac,
        }
        try:
            self._prepare_owned_write(expected)
            self._write(True, server, override, pac)
            if not self._matches_state(expected):
                raise RuntimeError(
                    "Windows не сохранила полный набор настроек системного прокси. "
                    f"Ожидалось {expected!r}, получено {self.read()!r}."
                )
            self.active = p
            self.applied_state = expected.copy()
            self.last_error = ""
            return True, f"Системный прокси подтверждён Windows: {server}"
        except Exception as exc:
            self.last_error = str(exc)
            self._rollback_failed_write(expected)
            return False, f"Не удалось подтвердить системный прокси: {exc}"

    def disable(self) -> tuple[bool, str]:
        try:
            if not self.backup_path.is_file():
                if self.applied_state is None:
                    return True, "Активный системный прокси приложения отсутствует"
                raise FileNotFoundError("Резервная копия исходных настроек отсутствует")
            if self.applied_state is None or not self._matches_state(self.applied_state):
                self.active = None
                self.applied_state = None
                raise RuntimeError(
                    "Системные настройки изменились после активации прокси или владение не подтверждено. "
                    "Текущие настройки оставлены без изменений; резервная копия сохранена."
                )
            if self.settings.get("windows.restore_on_exit", True):
                orig = json.loads(self.backup_path.read_text("utf-8"))
                if not self._valid_restore_state(orig):
                    raise ValueError("Резервная копия исходных настроек повреждена")
                expected = orig
            else:
                current = self.read()
                expected = {
                    "ProxyEnable": 0, "ProxyServer": current.get("ProxyServer", ""),
                    "ProxyOverride": current.get("ProxyOverride", ""),
                    "AutoConfigURL": current.get("AutoConfigURL", ""),
                }
                states = self._read_session_states()
                states.append(expected.copy())
                self._write_session_states(states)
            if not self._matches_state(expected):
                self._write(bool(expected["ProxyEnable"]), expected["ProxyServer"],
                            expected["ProxyOverride"], expected["AutoConfigURL"])
            if not self._matches_state(expected):
                raise RuntimeError("Windows не подтвердила полное восстановление четырёх полей системного прокси")
            self.active = None
            self.applied_state = None
            self.forget_backup()
            return True, "Прокси выключен, настройки восстановлены"
        except Exception as exc:
            self.last_error = str(exc)
            return False, f"Не удалось выключить прокси: {exc}"

    def forget_backup(self) -> None:
        # Remove the ownership marker first, so it cannot authorize a later backup.
        for path in (self.session_path, self.backup_path):
            try:
                path.unlink(missing_ok=True)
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
