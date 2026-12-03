"""Иконка в системном трее (необязательная зависимость pystray + Pillow).

Если библиотек нет — приложение спокойно работает без трея.
Все действия из трея передаются в GUI через очередь событий ядра (потокобезопасно).
"""
from __future__ import annotations

import threading
from typing import Optional


def _make_image(active: bool):
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    bg = (55, 214, 122, 255) if active else (76, 141, 255, 255)
    d.ellipse((4, 4, 60, 60), fill=(27, 31, 46, 255), outline=bg, width=4)
    d.line((20, 26, 44, 26), fill=bg, width=5)
    d.polygon([(44, 18), (54, 26), (44, 34)], fill=bg)
    d.line((20, 42, 44, 42), fill=bg, width=5)
    d.polygon([(20, 34), (10, 42), (20, 50)], fill=bg)
    return img


class TrayIcon:
    def __init__(self, core, title: str = "Proxy Switcher NG"):
        self.core = core
        self.title = title
        self.icon = None
        self.available = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> bool:
        try:
            import pystray
            from pystray import Menu, MenuItem as Item
        except Exception:
            return False
        try:
            menu = Menu(
                Item("Показать окно", lambda: self.core.emit("tray_show"), default=True),
                Item(self._toggle_text, lambda: self.core.emit("tray_toggle")),
                Item("Следующий прокси", lambda: self.core.emit("tray_next")),
                Item("Автопереключение", lambda: self.core.emit("tray_rotation"),
                     checked=lambda item: bool(self.core.rotator.enabled)),
                Menu.SEPARATOR,
                Item("Выход", lambda: self.core.emit("tray_quit")),
            )
            self.icon = pystray.Icon("proxyswitcherng", _make_image(False), self.title, menu)
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            self.available = True
            return True
        except Exception:
            self.icon = None
            self.available = False
            return False

    def _run(self) -> None:
        try:
            self.icon.run()
        except Exception:
            self.available = False

    def _toggle_text(self, item) -> str:
        return "Выключить прокси" if self.core.rotator.active else "Включить лучший прокси"

    def set_state(self, active: bool, tooltip: str) -> None:
        if not self.icon:
            return
        try:
            self.icon.icon = _make_image(active)
            self.icon.title = tooltip[:120]
        except Exception:
            pass

    def stop(self) -> None:
        try:
            if self.icon:
                self.icon.stop()
        except Exception:
            pass
        self.icon = None
        self.available = False
