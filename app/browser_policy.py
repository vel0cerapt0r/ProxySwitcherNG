"""Temporary per-user browser proxy policies for ProxySwitcherNG."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from .config import data_dir

CHROMIUM_PROXY = {
    "ProxyMode": "fixed_servers",
    "ProxyServer": "127.0.0.1:17890",
    "ProxyBypassList": "<local>",
}
FIREFOX_VALUES = {
    "Mode": "manual",
    "Locked": 1,
    "HTTPProxy": "127.0.0.1:17890",
    "UseHTTPProxyForAllProtocols": 1,
    "Passthrough": "<local>",
}
TARGETS = {
    "Chrome": (r"Software\Policies\Google\Chrome", ("ProxySettings",),
               r"Software\Policies\Google\Chrome",
               ("ProxySettings", "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList")),
    "Edge": (r"Software\Policies\Microsoft\Edge", ("ProxySettings",),
             r"Software\Policies\Microsoft\Edge",
             ("ProxySettings", "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList")),
    "Firefox": (r"Software\Policies\Mozilla\Firefox\Proxy", tuple(FIREFOX_VALUES),
                r"Software\Policies\Mozilla\Firefox\Proxy", tuple(FIREFOX_VALUES)),
}


def _encode(value):
    if isinstance(value, bytes):
        return {"__bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, list):
        return [_encode(item) for item in value]
    if isinstance(value, tuple):
        return {"__tuple__": [_encode(item) for item in value]}
    return value


def _decode(value):
    if isinstance(value, dict) and "__bytes__" in value:
        return base64.b64decode(value["__bytes__"])
    if isinstance(value, dict) and "__tuple__" in value:
        return tuple(_decode(item) for item in value["__tuple__"])
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


class BrowserProxyPolicyManager:
    """Apply/restore browser policies in HKCU without changing extensions."""

    def __init__(self, registry=None, backup_path: Path | None = None,
                 host: str = "127.0.0.1", port: int = 17890):
        self.registry = registry
        self.proxy_server = f"{host}:{int(port)}"
        self.backup_path = backup_path or (data_dir() / "browser_proxy_policy_backup.json")
        self.last_error = ""
        self._applied = False
        if self.backup_path.exists():
            self.restore()

    def _reg(self):
        if self.registry is not None:
            return self.registry
        if sys.platform != "win32":
            raise OSError("Политики браузеров доступны только в Windows")
        import winreg
        return winreg

    def _machine_conflict(self, reg, path: str, names: tuple[str, ...]) -> bool:
        try:
            with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, path, 0, reg.KEY_READ) as key:
                for name in names:
                    try:
                        reg.QueryValueEx(key, name)
                        return True
                    except FileNotFoundError:
                        continue
        except FileNotFoundError:
            return False
        return False

    def _snapshot_key(self, reg, path: str, names: tuple[str, ...]) -> dict:
        item = {"existed": False, "values": {}}
        try:
            with reg.OpenKey(reg.HKEY_CURRENT_USER, path, 0, reg.KEY_READ) as key:
                item["existed"] = True
                for name in names:
                    try:
                        value, value_type = reg.QueryValueEx(key, name)
                        item["values"][name] = {
                            "exists": True, "type": int(value_type), "data": _encode(value)
                        }
                    except FileNotFoundError:
                        item["values"][name] = {"exists": False}
        except FileNotFoundError:
            for name in names:
                item["values"][name] = {"exists": False}
        return item

    @staticmethod
    def _write(reg, path: str, name: str, value, value_type: int) -> None:
        key = reg.CreateKeyEx(reg.HKEY_CURRENT_USER, path, 0, reg.KEY_SET_VALUE)
        try:
            reg.SetValueEx(key, name, 0, value_type, value)
        finally:
            key.Close()

    def _restore_snapshot(self, reg, path: str, item: dict) -> None:
        try:
            key = reg.OpenKey(reg.HKEY_CURRENT_USER, path, 0,
                              reg.KEY_SET_VALUE | reg.KEY_QUERY_VALUE)
        except FileNotFoundError:
            key = None
        if key is not None:
            try:
                for name, saved in item.get("values", {}).items():
                    if saved.get("exists"):
                        reg.SetValueEx(key, name, 0, int(saved["type"]), _decode(saved["data"]))
                    else:
                        try:
                            reg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
            finally:
                key.Close()
        if not item.get("existed"):
            try:
                reg.DeleteKey(reg.HKEY_CURRENT_USER, path)
            except OSError:
                pass

    def apply(self) -> tuple[bool, str]:
        try:
            reg = self._reg()
            # Check the required registry capability up front. On managed Windows
            # installations HKCU\Software\Policies may be ACL-protected.
            try:
                probe = reg.OpenKey(
                    reg.HKEY_CURRENT_USER, r"Software\Policies", 0,
                    reg.KEY_READ | reg.KEY_CREATE_SUB_KEY
                )
                probe.Close()
            except PermissionError:
                return False, (
                    "Windows запретила запись в HKCU\Software\Policies. "
                    "Прокси браузеров не включён; остальные настройки можно сохранить. "
                    "Права реестра и защиту Windows приложение не меняет."
                )
            if self.backup_path.exists():
                ok, message = self.restore()
                if not ok:
                    return False, message

            applied, skipped = [], []
            for name, (_, _, machine_path, machine_names) in TARGETS.items():
                if self._machine_conflict(reg, machine_path, machine_names):
                    skipped.append(name + " (есть машинная политика)")
                else:
                    applied.append(name)
            if not applied:
                return False, "Не удалось подключить браузеры: " + "; ".join(skipped)

            snapshot = {}
            for name in applied:
                user_path, value_names, _, _ = TARGETS[name]
                snapshot[user_path] = self._snapshot_key(reg, user_path, value_names)
            self.backup_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.backup_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(snapshot, ensure_ascii=False), "utf-8")
            tmp.replace(self.backup_path)

            try:
                for name in applied:
                    user_path, _, _, _ = TARGETS[name]
                    if name in ("Chrome", "Edge"):
                        chromium_policy = dict(CHROMIUM_PROXY)
                        chromium_policy["ProxyServer"] = self.proxy_server
                        payload = json.dumps(chromium_policy, separators=(",", ":"))
                        self._write(reg, user_path, "ProxySettings", payload, reg.REG_SZ)
                    else:
                        firefox_values = dict(FIREFOX_VALUES)
                        firefox_values["HTTPProxy"] = self.proxy_server
                        for value_name, value in firefox_values.items():
                            value_type = reg.REG_DWORD if isinstance(value, int) else reg.REG_SZ
                            self._write(reg, user_path, value_name, value, value_type)
            except Exception:
                self.restore()
                raise

            self._applied = True
            message = "Браузеры подключены к локальному шлюзу: " + ", ".join(applied)
            if skipped:
                message += ". Пропущены: " + "; ".join(skipped)
            message += ". Файлы расширений не изменялись."
            return True, message
        except Exception as exc:
            self.last_error = str(exc)
            return False, f"Не удалось применить политики браузеров: {exc}"

    def restore(self) -> tuple[bool, str]:
        if not self.backup_path.exists():
            self._applied = False
            return True, "Резервных настроек браузеров нет"
        try:
            reg = self._reg()
            snapshot = json.loads(self.backup_path.read_text("utf-8"))
            for path, item in snapshot.items():
                self._restore_snapshot(reg, path, item)
            self.backup_path.unlink(missing_ok=True)
            self._applied = False
            return True, "Исходные политики браузеров восстановлены"
        except Exception as exc:
            self.last_error = str(exc)
            return False, f"Не удалось восстановить политики браузеров: {exc}"
