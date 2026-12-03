"""Оформление: палитра, шрифты и тёмная тема для таблицы ttk."""
from __future__ import annotations

import sys
import tkinter.font as tkfont
from tkinter import ttk

DARK = {
    "bg": "#141722",
    "panel": "#1b1f2e",
    "panel2": "#232839",
    "border": "#2e3448",
    "fg": "#e7eaf3",
    "dim": "#98a1b8",
    "accent": "#4c8dff",
    "accent_hover": "#3a78e0",
    "green": "#37d67a",
    "green_dark": "#1f7a4d",
    "red": "#ff5f56",
    "red_dark": "#8c3a36",
    "yellow": "#ffc857",
    "grey": "#6d7689",
    "row_alt": "#1e2231",
    "sel": "#2f4d80",
}
LIGHT = {
    "bg": "#f2f4f8",
    "panel": "#ffffff",
    "panel2": "#e9edf5",
    "border": "#d3d9e6",
    "fg": "#1a1e29",
    "dim": "#5c6579",
    "accent": "#2f6fe0",
    "accent_hover": "#2559b8",
    "green": "#1a9e57",
    "green_dark": "#14713f",
    "red": "#d93b32",
    "red_dark": "#a32c25",
    "yellow": "#b8860b",
    "grey": "#8a92a3",
    "row_alt": "#f6f8fc",
    "sel": "#cfe0ff",
}


def palette(mode: str = "dark") -> dict:
    return dict(DARK if mode != "light" else LIGHT)


def ui_font(root, size: int = 13, weight: str = "normal") -> tuple:
    families = set(tkfont.families(root))
    for name in ("Segoe UI", "Inter", "SF Pro Text", "Ubuntu", "DejaVu Sans", "Helvetica"):
        if name in families:
            return (name, size, weight)
    return ("TkDefaultFont", size, weight)


def mono_font(root, size: int = 12) -> tuple:
    families = set(tkfont.families(root))
    for name in ("Consolas", "Cascadia Mono", "DejaVu Sans Mono", "Menlo", "Courier New"):
        if name in families:
            return (name, size)
    return ("TkFixedFont", size)


def apply_ttk_theme(root, pal: dict, font: tuple, row_height: int = 26) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("Proxy.TFrame", background=pal["panel"])
    style.configure("Proxy.Treeview",
                    background=pal["panel"], fieldbackground=pal["panel"],
                    foreground=pal["fg"], rowheight=row_height, borderwidth=0,
                    font=font, relief="flat")
    style.configure("Proxy.Treeview.Heading",
                    background=pal["panel2"], foreground=pal["dim"],
                    relief="flat", borderwidth=0, font=(font[0], font[1] - 1, "bold"),
                    padding=(6, 7))
    style.map("Proxy.Treeview.Heading",
              background=[("active", pal["border"])],
              foreground=[("active", pal["fg"])])
    style.map("Proxy.Treeview",
              background=[("selected", pal["sel"])],
              foreground=[("selected", pal["fg"])])
    style.configure("Proxy.Vertical.TScrollbar",
                    background=pal["panel2"], troughcolor=pal["panel"],
                    bordercolor=pal["panel"], arrowcolor=pal["dim"],
                    darkcolor=pal["panel2"], lightcolor=pal["panel2"])
    style.map("Proxy.Vertical.TScrollbar", background=[("active", pal["border"])])
    style.layout("Proxy.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])


def status_color(pal: dict, status: str) -> str:
    return {
        "alive": pal["green"],
        "dead": pal["grey"],
        "checking": pal["yellow"],
    }.get(status, pal["dim"])


def anon_color(pal: dict, anonymity: str) -> str:
    return {
        "elite": pal["green"],
        "anonymous": pal["yellow"],
        "transparent": pal["red"],
    }.get(anonymity, pal["dim"])


def is_windows() -> bool:
    return sys.platform == "win32"
