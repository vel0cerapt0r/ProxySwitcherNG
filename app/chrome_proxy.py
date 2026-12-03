"""Detect Chrome extensions that may override the Windows system proxy."""
from __future__ import annotations

import json
import os
from pathlib import Path


def _localized_name(entry: dict, extension_root: Path, fallback: str) -> str:
    name = str(entry.get("manifest", {}).get("name") or fallback)
    if not (name.startswith("__MSG_") and name.endswith("__")):
        return name
    key = name[6:-2]
    manifest = entry.get("manifest", {})
    locale = manifest.get("current_locale") or manifest.get("default_locale") or "en"
    for language in (locale, "ru", "en"):
        messages = extension_root / "_locales" / language / "messages.json"
        try:
            data = json.loads(messages.read_text("utf-8"))
            value = data.get(key, {}).get("message")
            if value:
                return str(value)
        except (OSError, ValueError, TypeError):
            continue
    return fallback


def find_chrome_proxy_extensions(user_data_dir: str | Path | None = None) -> list[dict]:
    """Return enabled Chrome extensions with proxy permission and non-system mode.

    This is a conservative conflict detector, not proof that an extension currently
    changes routing. Disabled extensions and extensions explicitly set to system
    mode are ignored.
    """
    if user_data_dir is None:
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            return []
        user_data_dir = Path(local) / "Google" / "Chrome" / "User Data"
    base = Path(user_data_dir)
    if not base.is_dir():
        return []

    found: list[dict] = []
    try:
        profiles = [p for p in base.iterdir() if p.is_dir()]
    except OSError:
        return []

    for profile in profiles:
        secure_file = profile / "Secure Preferences"
        extensions_root = profile / "Extensions"
        try:
            secure = json.loads(secure_file.read_text("utf-8"))
            settings = secure.get("extensions", {}).get("settings", {})
        except (OSError, ValueError, TypeError):
            continue

        for extension_id, entry in settings.items():
            if not isinstance(entry, dict):
                continue
            permissions = entry.get("active_permissions", {}).get("api", [])
            if "proxy" not in permissions:
                continue
            if entry.get("disable_reasons"):
                continue
            mode = str(entry.get("preferences", {}).get("proxy", {}).get("mode", "") or "")
            if mode.lower() == "system":
                continue

            relative = str(entry.get("path") or "")
            extension_root = extensions_root / relative
            name = _localized_name(entry, extension_root, extension_id)
            found.append({
                "id": extension_id,
                "name": name,
                "profile": profile.name,
                "mode": mode or "не указан",
            })

    found.sort(key=lambda item: (item["profile"].lower(), item["name"].lower()))
    return found
