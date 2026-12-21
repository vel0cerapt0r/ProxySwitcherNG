"""Таблица прокси на ttk.Treeview: сортировка, множественный выбор, контекстное меню."""
from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional

from ..models import ANON_RU, ANON_RANK, Proxy
from . import theme

COLUMNS = [
    ("status", "Статус", 100, "w"),
    ("address", "Адрес", 165, "w"),
    ("scheme", "Тип", 72, "center"),
    ("country", "Страна", 110, "w"),
    ("anon", "Анонимность", 105, "w"),
    ("latency", "Задержка", 85, "e"),
    ("reliability", "Надёжность", 88, "e"),
    ("quality", "Оценка", 65, "e"),
    ("https", "HTTPS", 62, "center"),
    ("post", "POST", 55, "center"),
    ("speed", "КБ/с", 62, "e"),
    ("checked", "Проверен", 82, "center"),
    ("source", "Источник", 130, "w"),
]
MAX_ROWS = 2500


def fmt_time(ts: float) -> str:
    if not ts:
        return "—"
    return time.strftime("%H:%M:%S", time.localtime(ts))


class ProxyTable(ttk.Frame):
    def __init__(self, master, pal: dict, font: tuple,
                 on_activate: Callable[[Proxy], None],
                 on_select: Callable[[Optional[Proxy]], None],
                 commands: dict[str, Callable]):
        super().__init__(master, style="Proxy.TFrame")
        self.pal = pal
        self.font = font
        self.on_activate = on_activate
        self.on_select = on_select
        self.commands = commands
        self.sort_col = "status"
        self.sort_desc = False
        self.rows: dict[str, Proxy] = {}
        self._data: list[Proxy] = []
        self.active_key: Optional[str] = None
        self.cap_notice = ""
        self._selection_anchor: Optional[str] = None
        self._drag_selecting = False
        self._drag_ctrl = False
        self._drag_base_selection: list[str] = []
        self._drag_last_iid: Optional[str] = None

        self.tree = ttk.Treeview(self, columns=[c[0] for c in COLUMNS], show="headings",
                                 style="Proxy.Treeview", selectmode="extended")
        for key, title, width, anchor in COLUMNS:
            self.tree.heading(key, text=title, command=lambda k=key: self.sort_by(k))
            self.tree.column(key, width=width, minwidth=55, anchor=anchor, stretch=(key in ("address", "source", "country")))
        self.scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview,
                                    style="Proxy.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=self.scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.scroll.grid(row=0, column=1, sticky="ns")
        self.hscroll = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview,
                                     style="Proxy.Vertical.TScrollbar")
        self.tree.configure(xscrollcommand=self.hscroll.set)
        self.hscroll.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        # Цветовая заливка строк по статусу.
        dark = pal["bg"].lower() == "#141722"
        status_bg = ({
            "alive": "#173b2b", "dead": "#452322",
            "checking": "#45391e", "unknown": "#252a38",
        } if dark else {
            "alive": "#e0f4e8", "dead": "#fde7e5",
            "checking": "#fff3d6", "unknown": "#f2f4f8",
        })
        self.tree.tag_configure("alive", foreground=pal["green"], background=status_bg["alive"])
        self.tree.tag_configure("dead", foreground=pal["red"], background=status_bg["dead"])
        self.tree.tag_configure("checking", foreground=pal["yellow"], background=status_bg["checking"])
        self.tree.tag_configure("unknown", foreground=pal["dim"], background=status_bg["unknown"])
        self.tree.tag_configure("active", background=pal["sel"])
        self.tree.tag_configure("fav", foreground=pal["yellow"])

        self.tree.bind("<<TreeviewSelect>>", self._selected)
        # Явная реализация Ctrl/Shift выбора: стабильнее стандартного поведения
        # ttk.Treeview на разных темах Windows и при частых обновлениях строк.
        self.tree.bind("<Button-1>", self._multi_select_click)
        self.tree.bind("<B1-Motion>", self._multi_select_motion)
        self.tree.bind("<ButtonRelease-1>", self._multi_select_release)
        self.tree.bind("<Control-a>", self._select_all)
        self.tree.bind("<Control-A>", self._select_all)
        self.tree.bind("<Double-1>", self._double_click)
        self.tree.bind("<Return>", lambda e: self._activate_selected())
        self.tree.bind("<Button-3>", self._popup)
        self.tree.bind("<Button-2>", self._popup)

        self.menu = tk.Menu(self, tearoff=0, bg=pal["panel2"], fg=pal["fg"],
                            activebackground=pal["accent"], activeforeground="#ffffff",
                            bd=0, font=(font[0], font[1] - 1))
        for label, cmd in (
            ("Применить (сделать активным)", "activate"),
            ("Проверить выбранные", "check"),
            ("В избранное / из избранного", "favorite"),
            ("Копировать адрес", "copy_addr"),
            ("Копировать URL прокси", "copy_url"),
            ("Удалить из списка", "delete"),
        ):
            self.menu.add_command(label=label, command=lambda c=cmd: self._run(c))

    # ---------- данные ----------
    def set_data(self, proxies: list[Proxy], keep_selection: bool = True) -> None:
        selected = set(self.selected_keys()) if keep_selection else set()
        self._data = list(proxies)
        self._sort_data()
        self.tree.delete(*self.tree.get_children())
        self.rows.clear()
        visible = self._data[:MAX_ROWS]
        self.cap_notice = (f"показаны первые {MAX_ROWS} из {len(self._data)} — уточните фильтр"
                           if len(self._data) > MAX_ROWS else "")
        for p in visible:
            self._insert(p)
        if selected:
            kids = [k for k in selected if self.tree.exists(k)]
            if kids:
                self.tree.selection_set(kids)
        self._update_headings()

    def sync_data(self, proxies: list[Proxy], keep_selection: bool = True) -> None:
        """Synchronize rows in small UI-thread batches so large imports stay responsive."""
        selected = set(self.selected_keys()) if keep_selection else set()
        self._data = list(proxies)
        self._sort_data()
        visible = self._data[:MAX_ROWS]
        visible_keys = {p.key for p in visible}
        self.cap_notice = (f"показаны первые {MAX_ROWS} из {len(self._data)} — уточните фильтр"
                           if len(self._data) > MAX_ROWS else "")

        # Invalidate an older refresh if the user changes filters during rendering.
        self._sync_generation = getattr(self, "_sync_generation", 0) + 1
        generation = self._sync_generation
        operations = []
        for key in list(self.rows):
            if key not in visible_keys:
                operations.append(("delete", key, None))
        for proxy in visible:
            operations.append(("upsert", proxy.key, proxy))

        desired = [proxy.key for proxy in visible]
        batch_size = 60

        def apply_batch(offset: int = 0) -> None:
            if generation != self._sync_generation:
                return
            end = min(offset + batch_size, len(operations))
            for action, key, proxy in operations[offset:end]:
                if action == "delete":
                    if self.tree.exists(key):
                        self.tree.delete(key)
                    self.rows.pop(key, None)
                elif self.tree.exists(key):
                    self.rows[key] = proxy
                    self.tree.item(key, values=self._values(proxy), tags=self._tags(proxy))
                else:
                    self._insert(proxy)

            if end < len(operations):
                self.after(1, lambda: apply_batch(end))
                return

            current = list(self.tree.get_children(""))
            if current != desired:
                reorder_batch(current, desired, 0)
                return
            finish_sync()

        def finish_sync() -> None:
            if generation != self._sync_generation:
                return
            if selected:
                kids = [key for key in selected if self.tree.exists(key)]
                self.tree.selection_set(kids)
            self._update_headings()

        def reorder_batch(current: list[str], desired_order: list[str], offset: int) -> None:
            if generation != self._sync_generation:
                return
            end = min(offset + batch_size, len(desired_order))
            for index in range(offset, end):
                key = desired_order[index]
                if index < len(current) and current[index] == key:
                    continue
                if key in current:
                    current.remove(key)
                current.insert(index, key)
                if self.tree.exists(key):
                    self.tree.move(key, "", index)
            if end < len(desired_order):
                self.after(1, lambda: reorder_batch(current, desired_order, end))
            else:
                finish_sync()

        apply_batch()

    def _insert(self, p: Proxy) -> None:
        try:
            self.tree.insert("", "end", iid=p.key, values=self._values(p), tags=self._tags(p))
            self.rows[p.key] = p
        except tk.TclError:
            pass

    def update_row(self, p: Proxy) -> None:
        if self.tree.exists(p.key):
            self.rows[p.key] = p
            self.tree.item(p.key, values=self._values(p), tags=self._tags(p))
        elif p.key in self.rows:
            self.rows.pop(p.key, None)

    def resort(self) -> None:
        """Reorder visible rows after ping/status values change without rebuilding the table."""
        self._sort_data()
        for index, proxy in enumerate(self._data[:MAX_ROWS]):
            if self.tree.exists(proxy.key):
                self.tree.move(proxy.key, "", index)
        self._update_headings()

    def maybe_add(self, p: Proxy, predicate: Callable[[Proxy], bool]) -> None:
        """Добавляет строку, если прокси подходит под текущий фильтр и есть место."""
        if p.key in self.rows:
            self.update_row(p)
            return
        if len(self.rows) >= MAX_ROWS or not predicate(p):
            return
        self._insert(p)
        self._data.append(p)

    def remove_keys(self, keys: list[str]) -> None:
        for k in keys:
            if self.tree.exists(k):
                self.tree.delete(k)
            self.rows.pop(k, None)
        self._data = [p for p in self._data if p.key not in set(keys)]

    def set_active(self, key: Optional[str]) -> None:
        old, self.active_key = self.active_key, key
        for k in (old, key):
            if k and self.tree.exists(k) and k in self.rows:
                self.tree.item(k, tags=self._tags(self.rows[k]))

    def _values(self, p: Proxy) -> tuple:
        star = "★ " if p.favorite else ""
        status = {"alive": "● работает", "dead": "○ мёртв", "checking": "… проверка",
                  "unknown": "· не проверен"}.get(p.status, p.status)
        country = p.country or "—"
        if p.country_name and p.country:
            country = f"{p.country} · {p.country_name[:14]}"
        elif p.city:
            country = p.city[:16]
        return (
            star + status,
            p.address,
            p.scheme_ru,
            country,
            ANON_RU.get(p.anonymity, "—"),
            f"{p.latency_ms} мс" if p.latency_ms is not None else "—",
            f"{p.reliability() * 100:.0f}%" if p.checks or p.successes or p.fails else "—",
            f"{p.quality_score()}/100" if p.status == "alive" else "—",
            "да" if p.https_ok else "—",
            "да" if p.post_ok else "—",
            f"{p.speed_kbps:.0f}" if p.speed_kbps else "—",
            fmt_time(p.last_check),
            (p.source or "—")[:40],
        )

    def _tags(self, p: Proxy) -> tuple:
        tags = [p.status if p.status in ("alive", "dead", "checking") else "unknown"]
        if p.favorite:
            tags.append("fav")
        if self.active_key and p.key == self.active_key:
            tags.insert(0, "active")
        return tuple(tags)

    # ---------- сортировка ----------
    def sort_by(self, col: str) -> None:
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col, self.sort_desc = col, col in ("latency", "checked", "speed", "reliability")
            if col == "latency":
                self.sort_desc = False
        self.resort()

    def _sort_data(self) -> None:
        col = self.sort_col

        def key(p: Proxy):
            if col == "status":
                rank = {"alive": 0, "checking": 1, "unknown": 2, "dead": 3}.get(p.status, 4)
                # Рабочие прокси сортируются по фактической задержке: быстрые выше.
                # Оценка качества используется только при одинаковом ping.
                latency = p.latency_ms if p.latency_ms is not None else 10 ** 9
                quality = -p.quality_score() if p.status == "alive" else 0
                return (rank, latency, quality, -(p.last_check or 0))
            if col == "address":
                return tuple(int(x) if x.isdigit() else 0 for x in p.host.split(".")) + (p.port,)
            if col == "scheme":
                return p.scheme
            if col == "country":
                return (p.country or "zz", p.city or "")
            if col == "anon":
                return -ANON_RANK.get(p.anonymity, 0)
            if col == "latency":
                return p.latency_ms if p.latency_ms is not None else 10 ** 9
            if col == "reliability":
                return p.reliability()
            if col == "quality":
                return -p.quality_score()
            if col == "https":
                return not p.https_ok
            if col == "post":
                return not p.post_ok
            if col == "speed":
                return -(p.speed_kbps or 0)
            if col == "checked":
                return -(p.last_check or 0)
            if col == "source":
                return p.source or ""
            return 0

        try:
            self._data.sort(key=key, reverse=self.sort_desc)
        except TypeError:
            pass

    def _update_headings(self) -> None:
        for k, title, _w, _a in COLUMNS:
            arrow = ""
            if k == self.sort_col:
                arrow = " ↓" if self.sort_desc else " ↑"
            self.tree.heading(k, text=title + arrow)

    # ---------- выбор ----------
    def selected_keys(self) -> list[str]:
        return list(self.tree.selection())

    def selected(self) -> list[Proxy]:
        return [self.rows[k] for k in self.selected_keys() if k in self.rows]

    def first_selected(self) -> Optional[Proxy]:
        sel = self.selected()
        return sel[0] if sel else None

    def visible_proxies(self) -> list[Proxy]:
        return list(self._data)

    def _multi_select_click(self, event):
        """Клик и начало выделения протягиванием мыши."""
        if self.tree.identify_region(event.x, event.y) not in ("cell", "tree"):
            self._drag_selecting = False
            return None
        iid = self.tree.identify_row(event.y)
        if not iid:
            self._drag_selecting = False
            return None
        children = list(self.tree.get_children(""))
        current = list(self.tree.selection())
        ctrl = bool(event.state & 0x0004)
        shift = bool(event.state & 0x0001)
        if shift and self._selection_anchor in children:
            a, b = children.index(self._selection_anchor), children.index(iid)
            lo, hi = sorted((a, b))
            picked = children[lo:hi + 1]
            self.tree.selection_set(list(dict.fromkeys(current + picked)) if ctrl else picked)
            self._drag_base_selection = current if ctrl else []
        elif ctrl:
            if iid in current:
                self.tree.selection_remove(iid)
            else:
                self.tree.selection_add(iid)
            self._selection_anchor = iid
            self._drag_base_selection = list(self.tree.selection())
        else:
            self.tree.selection_set(iid)
            self._selection_anchor = iid
            self._drag_base_selection = []
        self._drag_selecting = True
        self._drag_ctrl = ctrl
        self._drag_last_iid = iid
        self.tree.focus(iid)
        self.tree.see(iid)
        self._selected()
        return "break"

    def _multi_select_motion(self, event):
        """Выделяет диапазон строк протягиванием левой кнопки мыши."""
        if not self._drag_selecting or not self._selection_anchor:
            return None
        iid = self.tree.identify_row(event.y)
        children = list(self.tree.get_children(""))
        if not iid or iid not in children or self._selection_anchor not in children:
            return "break"
        if iid == self._drag_last_iid:
            return "break"
        a, b = children.index(self._selection_anchor), children.index(iid)
        lo, hi = sorted((a, b))
        picked = children[lo:hi + 1]
        if self._drag_ctrl:
            picked = list(dict.fromkeys(self._drag_base_selection + picked))
        self.tree.selection_set(picked)
        self._drag_last_iid = iid
        self.tree.focus(iid)
        self._selected()
        return "break"

    def _multi_select_release(self, _event=None):
        self._drag_selecting = False
        self._drag_last_iid = None
        return None

    def _select_all(self, _event=None):
        self.tree.selection_set(self.tree.get_children(""))
        self._selected()
        return "break"

    def _selected(self, _event=None) -> None:
        self.on_select(self.first_selected())

    def _double_click(self, _event=None) -> None:
        self._activate_selected()

    def _activate_selected(self) -> None:
        p = self.first_selected()
        if p:
            self.on_activate(p)

    def _popup(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self._selected()
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()

    def _run(self, cmd: str) -> None:
        fn = self.commands.get(cmd)
        if fn:
            fn()
