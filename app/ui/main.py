"""Главное окно приложения."""
from __future__ import annotations

import queue
import time
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk

from ..config import APP_TITLE, APP_VERSION, data_dir
from ..core import Core
from ..models import ALIVE, ANON_RU, DEAD, Proxy
from ..storage import filter_proxies
from ..tray import TrayIcon
from . import theme
from .dialogs import (AboutDialog, AddProxyDialog, ExportDialog, ImportDialog, SettingsDialog)
from .table import ProxyTable

FOLDERS = [
    ("all", "Все прокси"),
    ("alive", "Рабочие"),
    ("fast", "Быстрые (<500 мс)"),
    ("elite", "Элитные"),
    ("https", "С поддержкой HTTPS"),
    ("favorites", "Избранное"),
    ("manual", "Добавленные вручную"),
    ("http", "HTTP / HTTPS"),
    ("socks4", "SOCKS4"),
    ("socks5", "SOCKS5"),
    ("unknown", "Не проверенные"),
    ("dead", "Нерабочие"),
]
INTERVALS = ["10 с", "30 с", "60 с", "2 мин", "5 мин", "15 мин"]
INTERVAL_MAP = {"10 с": 10, "30 с": 30, "60 с": 60, "2 мин": 120, "5 мин": 300, "15 мин": 900}


class MainWindow(ctk.CTk):
    def __init__(self, core: Core, start_minimized: bool = False):
        super().__init__()
        self.core = core
        self.pal = theme.palette(core.settings.get("ui.theme", "dark"))
        ctk.set_appearance_mode(core.settings.get("ui.theme", "dark"))
        try:
            ctk.set_default_color_theme("blue")
        except Exception:
            pass
        base = theme.ui_font(self, int(core.settings.get("ui.font_size", 13)))
        self.fam, self.fsize = base[0], base[1]
        self.f_ui = ctk.CTkFont(family=self.fam, size=self.fsize)
        self.f_small = ctk.CTkFont(family=self.fam, size=self.fsize - 1)
        self.f_bold = ctk.CTkFont(family=self.fam, size=self.fsize, weight="bold")
        self.f_title = ctk.CTkFont(family=self.fam, size=self.fsize + 7, weight="bold")
        self.f_mono = ctk.CTkFont(family=theme.mono_font(self, self.fsize - 1)[0], size=self.fsize - 1)
        theme.apply_ttk_theme(self, self.pal, (self.fam, self.fsize - 1), row_height=self.fsize + 13)

        self.title(f"{APP_TITLE} {APP_VERSION}")
        self.geometry("1340x840")
        self.minsize(1100, 680)
        self.configure(fg_color=self.pal["bg"])
        self._set_window_icon()

        self.folder = "all"
        self.search_var = tk.StringVar()
        self.hide_dead_var = tk.BooleanVar(value=bool(core.settings.get("ui.hide_dead", False)))
        self._pending_refresh = 0.0
        self._last_counters = 0.0
        self._last_history_refresh = 0.0
        self._progress = (0, 0, 0)
        self._check_started = 0.0
        self._selected: Optional[Proxy] = None
        self._pending_check_rows: dict[str, Proxy] = {}
        self._last_check_rows_flush = 0.0
        self._quitting = False

        self._build_header()
        self._build_toolbar()
        self._build_body()
        self._build_bottom()
        self._build_statusbar()
        self._bind_keys()

        self.tray = TrayIcon(core)
        if core.settings.get("windows.minimize_to_tray", True):
            self.tray.start()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.refresh_view()
        self._log(f"{APP_TITLE} запущен. Данные: {data_dir()}", "info")
        self._log("Режим локального шлюза: системные сетевые настройки Windows не изменяются.")
        if not len(self.core.store):
            self._log("Нажмите «Найти прокси» для загрузки списков; проверка запускается отдельно кнопкой «Проверить все».")
        if not theme.is_windows():
            self._log("Внимание: не Windows — переключение системного прокси работает в режиме эмуляции.", "warn")
        self.after(80, self._pump)
        if start_minimized and self.tray.available:
            self.after(300, self.withdraw)

    # ==================== интерфейс ====================
    def _set_window_icon(self) -> None:
        from ..config import resource_path
        ico = resource_path("assets/icon.ico")
        if theme.is_windows():
            try:
                import ctypes
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ProxySwitcherNG")
            except Exception:
                pass
        if ico.exists():
            try:
                self.after(200, lambda: self.iconbitmap(str(ico)))
            except Exception:
                pass

    def _card(self, master, **kw):
        return ctk.CTkFrame(master, fg_color=self.pal["panel"], corner_radius=10,
                            border_width=1, border_color=self.pal["border"], **kw)

    def _btn(self, master, text, command, kind="normal", width=None, **kw):
        colors = {
            "normal": (self.pal["panel2"], self.pal["border"], self.pal["fg"]),
            "primary": (self.pal["accent"], self.pal["accent_hover"], "#ffffff"),
            "green": (self.pal["green_dark"], self.pal["green"], "#ffffff"),
            "red": (self.pal["red_dark"], self.pal["red"], "#ffffff"),
            "ghost": ("transparent", self.pal["panel2"], self.pal["dim"]),
        }
        fg, hover, txt = colors[kind]
        return ctk.CTkButton(master, text=text, command=command, font=self.f_ui,
                             fg_color=fg, hover_color=hover, text_color=txt,
                             corner_radius=8, height=34,
                             width=width if width else 130, **kw)

    def _build_header(self) -> None:
        head = ctk.CTkFrame(self, fg_color=self.pal["bg"], corner_radius=0)
        head.pack(fill="x", padx=14, pady=(12, 6))
        left = ctk.CTkFrame(head, fg_color="transparent")
        left.pack(side="left")
        ctk.CTkLabel(left, text="Proxy Switcher NG", font=self.f_title,
                     text_color=self.pal["fg"]).pack(anchor="w")
        ctk.CTkLabel(left, text="поиск бесплатных прокси · проверка · переключение в один клик",
                     font=self.f_small, text_color=self.pal["dim"]).pack(anchor="w")

        right = ctk.CTkFrame(head, fg_color="transparent")
        right.pack(side="right")
        self.btn_next = self._btn(right, "Следующий прокси", self.do_next, "normal", width=150)
        self.btn_next.pack(side="right", padx=(8, 0))
        self.btn_power = self._btn(right, "Включить прокси", self.do_power, "green", width=170)
        self.btn_power.pack(side="right")

        card = self._card(head)
        card.pack(side="right", padx=14, ipadx=10, ipady=4)
        self.status_dot = ctk.CTkLabel(card, text="●", font=ctk.CTkFont(size=20),
                                       text_color=self.pal["grey"], width=22)
        self.status_dot.pack(side="left", padx=(10, 4), pady=8)
        box = ctk.CTkFrame(card, fg_color="transparent")
        box.pack(side="left", padx=(0, 12))
        self.status_title = ctk.CTkLabel(box, text="Прокси выключен", font=self.f_bold,
                                         text_color=self.pal["fg"], anchor="w")
        self.status_title.pack(anchor="w")
        self.status_sub = ctk.CTkLabel(box, text="трафик идёт напрямую", font=self.f_small,
                                       text_color=self.pal["dim"], anchor="w")
        self.status_sub.pack(anchor="w")

    def _build_toolbar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=14, pady=(0, 8))
        self.btn_fetch = self._btn(bar, "Найти прокси", self.do_fetch, "primary", width=160)
        self.btn_fetch.pack(side="left")
        self.btn_check = self._btn(bar, "Проверить все", self.do_check_all, width=130)
        self.btn_check.pack(side="left", padx=(8, 0))
        self.btn_check_sel = self._btn(bar, "Проверить выбранные", self.do_check_selected, width=170)
        self.btn_check_sel.pack(side="left", padx=(8, 0))
        self.btn_stop = self._btn(bar, "Стоп", self.do_stop, "red", width=90)
        self.btn_stop.pack(side="left", padx=(8, 0))
        self.btn_stop.configure(state="disabled")

        rot = self._card(bar)
        rot.pack(side="left", padx=12)
        self.rot_switch = ctk.CTkSwitch(rot, text="Автопереключение", font=self.f_small,
                                        command=self.do_toggle_rotation,
                                        progress_color=self.pal["green"],
                                        text_color=self.pal["fg"], switch_width=40)
        self.rot_switch.pack(side="left", padx=(12, 8), pady=6)
        if self.core.rotator.enabled:
            self.rot_switch.select()
        cur = int(self.core.settings.get("rotation.interval_sec", 60))
        label = next((k for k, v in INTERVAL_MAP.items() if v == cur), "60 с")
        self.interval_menu = ctk.CTkOptionMenu(rot, values=INTERVALS, width=90, height=26,
                                               font=self.f_small, dropdown_font=self.f_small,
                                               fg_color=self.pal["panel2"],
                                               button_color=self.pal["border"],
                                               command=self._interval_changed)
        self.interval_menu.set(label)
        self.interval_menu.pack(side="left", padx=(0, 12), pady=6)

        self._btn(bar, "Настройки", self.do_settings, "ghost", width=130).pack(side="right")
        self._btn(bar, "Справка", self.do_about, "ghost", width=90).pack(side="right", padx=(0, 4))

    def _build_body(self) -> None:
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=14)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        side = self._card(body, width=230)
        side.grid(row=0, column=0, sticky="nsw", padx=(0, 10))
        side.grid_propagate(False)
        ctk.CTkLabel(side, text="ПАПКИ", font=ctk.CTkFont(family=self.fam, size=self.fsize - 2, weight="bold"),
                     text_color=self.pal["dim"]).pack(anchor="w", padx=14, pady=(12, 6))
        self.folder_btns: dict[str, ctk.CTkButton] = {}
        for fid, title in FOLDERS:
            b = ctk.CTkButton(side, text=title, anchor="w", font=self.f_small, height=28,
                              fg_color="transparent", hover_color=self.pal["panel2"],
                              text_color=self.pal["fg"], corner_radius=6,
                              command=lambda f=fid: self.set_folder(f))
            b.pack(fill="x", padx=8, pady=1)
            self.folder_btns[fid] = b
        info = ctk.CTkFrame(side, fg_color="transparent")
        info.pack(side="bottom", fill="x", padx=14, pady=12)
        self.lbl_myip = ctk.CTkLabel(info, text="IP пользователя не запрашивается автоматически", font=self.f_small,
                                     text_color=self.pal["dim"], anchor="w", justify="left")
        self.lbl_myip.pack(anchor="w")
        self.lbl_sources = ctk.CTkLabel(info, text="", font=self.f_small,
                                        text_color=self.pal["dim"], anchor="w", justify="left")
        self.lbl_sources.pack(anchor="w", pady=(4, 0))
        self.lbl_geo = ctk.CTkLabel(info, text="Легенда: ● работает   ○ мёртв\n… проверка   ★ избранное",
                                    font=self.f_small, text_color=self.pal["grey"],
                                    anchor="w", justify="left")
        self.lbl_geo.pack(anchor="w", pady=(8, 0))

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)

        tools = ctk.CTkFrame(right, fg_color="transparent")
        tools.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        self._btn(tools, "+ Добавить", self.do_add, "normal", width=110).pack(side="left")
        self._btn(tools, "Импорт", self.do_import, "normal", width=90).pack(side="left", padx=6)
        self._btn(tools, "Экспорт", self.do_export, "normal", width=90).pack(side="left")
        self._btn(tools, "В избранное ★", self.do_favorite, "normal", width=130).pack(side="left", padx=6)
        self._btn(tools, "Удалить", self.do_delete, "normal", width=90).pack(side="left")
        self._btn(tools, "Очистить мёртвые", self.do_clean_dead, "ghost", width=150).pack(side="left", padx=6)

        self.search = ctk.CTkEntry(tools, textvariable=self.search_var, width=230, height=32,
                                   font=self.f_small, placeholder_text="Поиск: IP, страна, провайдер…",
                                   placeholder_text_color=self.pal["grey"],
                                   fg_color=self.pal["panel"], border_color=self.pal["border"],
                                   text_color=self.pal["fg"])
        self.search.pack(side="right")
        self.search_var.trace_add("write", lambda *_: self.refresh_view())
        ctk.CTkCheckBox(tools, text="скрывать мёртвые", variable=self.hide_dead_var,
                        font=self.f_small, command=self._hide_dead_changed,
                        text_color=self.pal["dim"], fg_color=self.pal["accent"],
                        hover_color=self.pal["accent_hover"], width=140).pack(side="right", padx=8)

        table_card = self._card(right)
        table_card.grid(row=1, column=0, sticky="nsew")
        table_card.rowconfigure(0, weight=1)
        table_card.columnconfigure(0, weight=1)
        self.table = ProxyTable(table_card, self.pal, (self.fam, self.fsize - 1),
                                on_activate=self.apply_proxy, on_select=self._on_select,
                                commands={
                                    "activate": self.do_apply_selected,
                                    "check": self.do_check_selected,
                                    "favorite": self.do_favorite,
                                    "copy_addr": lambda: self._copy("addr"),
                                    "copy_url": lambda: self._copy("url"),
                                    "delete": self.do_delete,
                                })
        self.table.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

    def _build_bottom(self) -> None:
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="x", padx=14, pady=(8, 0))
        self.tabs = ctk.CTkTabview(wrap, height=170, fg_color=self.pal["panel"],
                                   segmented_button_fg_color=self.pal["panel2"],
                                   segmented_button_selected_color=self.pal["accent"],
                                   segmented_button_selected_hover_color=self.pal["accent_hover"],
                                   segmented_button_unselected_color=self.pal["panel2"],
                                   text_color=self.pal["fg"], corner_radius=10,
                                   border_width=1, border_color=self.pal["border"])
        self.tabs.pack(fill="x")
        tab_log = self.tabs.add("Журнал")
        tab_det = self.tabs.add("Подробно о прокси")
        tab_hist = self.tabs.add("История и график")
        self.log_box = ctk.CTkTextbox(tab_log, font=self.f_mono, fg_color=self.pal["panel"],
                                      text_color=self.pal["dim"], wrap="none", height=120)
        self.log_box.pack(fill="both", expand=True, padx=4, pady=4)
        self.log_box.configure(state="disabled")

        hist = ctk.CTkFrame(tab_hist, fg_color="transparent")
        hist.pack(fill="both", expand=True, padx=6, pady=5)
        self.history_text = ctk.CTkTextbox(hist, font=self.f_mono, fg_color=self.pal["panel"],
                                           text_color=self.pal["dim"], wrap="none", height=110, width=650)
        self.history_text.pack(side="left", fill="both", expand=True, padx=(0, 8))
        chart_box = ctk.CTkFrame(hist, fg_color="transparent", width=390)
        chart_box.pack(side="right", fill="y")
        ctk.CTkLabel(chart_box, text="Качество последних проверок", font=self.f_small,
                     text_color=self.pal["dim"]).pack(anchor="w")
        self.history_canvas = tk.Canvas(chart_box, width=380, height=105,
                                        bg=self.pal["panel"], highlightthickness=0)
        self.history_canvas.pack(fill="x", expand=True)
        self._btn(chart_box, "Обновить историю", self._refresh_history_view,
                  "ghost", width=150).pack(anchor="e", pady=(3, 0))

        self.detail_labels: dict[str, ctk.CTkLabel] = {}
        grid = ctk.CTkFrame(tab_det, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=8, pady=6)
        fields = [("address", "Адрес"), ("scheme", "Тип"), ("status", "Статус"),
                  ("latency", "Задержка"), ("anon", "Анонимность"), ("https", "HTTPS / POST"),
                  ("exit", "Внешний IP"), ("geo", "Страна / город"), ("isp", "Провайдер"),
                  ("source", "Источник"), ("reliability", "Надёжность"), ("quality", "Оценка"), ("error", "Ошибка")]
        for i, (key, title) in enumerate(fields):
            r, c = divmod(i, 4)
            cell = ctk.CTkFrame(grid, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="w", padx=(0, 24), pady=2)
            ctk.CTkLabel(cell, text=title.upper(), font=ctk.CTkFont(family=self.fam, size=self.fsize - 3),
                         text_color=self.pal["grey"]).pack(anchor="w")
            lbl = ctk.CTkLabel(cell, text="—", font=self.f_small, text_color=self.pal["fg"],
                               anchor="w", justify="left")
            lbl.pack(anchor="w")
            self.detail_labels[key] = lbl
        grid.columnconfigure(4, weight=1)

    def _build_statusbar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=14, pady=8)
        self.lbl_counts = ctk.CTkLabel(bar, text="", font=self.f_small, text_color=self.pal["dim"])
        self.lbl_counts.pack(side="left")
        self.lbl_progress = ctk.CTkLabel(bar, text="готово", font=self.f_small, text_color=self.pal["dim"])
        self.lbl_progress.pack(side="right")
        self.progress = ctk.CTkProgressBar(bar, width=260, height=8,
                                           progress_color=self.pal["accent"],
                                           fg_color=self.pal["panel2"])
        self.progress.set(0)
        self.progress.pack(side="right", padx=12)

    def _bind_keys(self) -> None:
        self.bind("<Control-f>", lambda e: self.search.focus_set())
        self.bind("<F5>", lambda e: self.do_check_all())
        self.bind("<Control-n>", lambda e: self.do_add())
        self.bind("<Control-g>", lambda e: self.do_fetch())
        self.bind("<Delete>", lambda e: self.do_delete())
        self.bind("<Control-s>", lambda e: self.do_export())

    # ==================== отображение ====================
    def set_folder(self, fid: str) -> None:
        self.folder = fid
        self.refresh_view()

    def _hide_dead_changed(self) -> None:
        self.core.settings.set("ui.hide_dead", bool(self.hide_dead_var.get()))
        self.core.settings.save()
        self.refresh_view()

    def _matches(self, p: Proxy) -> bool:
        return bool(filter_proxies([p], self.folder, self.search_var.get(),
                                   hide_dead=bool(self.hide_dead_var.get())))

    def refresh_view(self) -> None:
        data = filter_proxies(self.core.store.all(), self.folder, self.search_var.get(),
                              hide_dead=bool(self.hide_dead_var.get()))
        self.table.sync_data(data)
        self.table.set_active(self.core.rotator.active.key if self.core.rotator.active else None)
        self._update_folder_buttons()
        self._update_counts()
        self._pending_refresh = 0.0

    def _update_folder_buttons(self) -> None:
        counts = self.core.store.counts()
        mapping = {"all": counts["all"], "alive": counts["alive"], "fast": counts["fast"],
                   "elite": counts["elite"], "favorites": counts["favorites"],
                   "http": counts["http"], "socks4": counts["socks4"], "socks5": counts["socks5"],
                   "dead": counts["dead"], "unknown": counts["unknown"]}
        for fid, title in FOLDERS:
            btn = self.folder_btns[fid]
            n = mapping.get(fid)
            text = f"{title}  ({n})" if n is not None else title
            selected = fid == self.folder
            btn.configure(text=text,
                          fg_color=self.pal["accent"] if selected else "transparent",
                          text_color="#ffffff" if selected else self.pal["fg"])
        enabled = sum(1 for s in self.core.sources if s.enabled)
        self.lbl_sources.configure(text=f"Источников включено: {enabled} из {len(self.core.sources)}")

    def _update_counts(self) -> None:
        c = self.core.store.counts()
        shown = len(self.table.visible_proxies())
        extra = f" · {self.table.cap_notice}" if self.table.cap_notice else ""
        self.lbl_counts.configure(
            text=f"Всего: {c['all']}   ·   рабочих: {c['alive']}   ·   мёртвых: {c['dead']}   ·   "
                 f"элитных: {c['elite']}   ·   в списке: {shown}{extra}")

    def _on_select(self, p: Optional[Proxy]) -> None:
        self._selected = p
        self._update_details(p)

    def _update_details(self, p: Optional[Proxy]) -> None:
        d = self.detail_labels
        if p is None:
            for lbl in d.values():
                lbl.configure(text="—")
            return
        rel = f"{p.successes}/{p.checks} успешных" if p.checks else "ещё не проверялся"
        geo = " / ".join(x for x in (p.country_name or p.country, p.city) if x) or "—"
        d["address"].configure(text=p.address + ("  ★" if p.favorite else ""))
        d["scheme"].configure(text=p.scheme_ru + ("  (с паролем)" if p.needs_auth else ""))
        d["status"].configure(text={"alive": "работает", "dead": "не работает",
                                    "checking": "проверяется", "unknown": "не проверен"}.get(p.status, p.status),
                              text_color=theme.status_color(self.pal, p.status))
        d["latency"].configure(text=f"{p.latency_ms} мс" if p.latency_ms is not None else "—")
        d["anon"].configure(text=ANON_RU.get(p.anonymity, "—"),
                            text_color=theme.anon_color(self.pal, p.anonymity))
        d["https"].configure(text=f"{'да' if p.https_ok else 'нет'} / {'да' if p.post_ok else 'нет'}")
        d["exit"].configure(text=p.exit_ip or "—")
        d["geo"].configure(text=geo)
        d["isp"].configure(text=(p.isp or "—")[:38])
        d["source"].configure(text=(p.source or "—")[:38])
        d["reliability"].configure(text=rel)
        d["quality"].configure(text=f"{p.quality_score()}/100")
        d["error"].configure(text=(p.error or "—")[:38],
                             text_color=self.pal["red"] if p.error else self.pal["dim"])

    def _update_header(self) -> None:
        p = self.core.rotator.active
        if p is None:
            self.status_dot.configure(text_color=self.pal["grey"])
            self.status_title.configure(text="Прокси выключен")
            self.status_sub.configure(text=(f"локальный шлюз {self.core.gateway.host}:{self.core.gateway.port} · прямое соединение"
                                               if self.core.gateway.running else "системные настройки Windows не изменяются"))
            self.btn_power.configure(text="Включить прокси", fg_color=self.pal["green_dark"],
                                     hover_color=self.pal["green"])
        else:
            self.status_dot.configure(text_color=self.pal["green"])
            self.status_title.configure(text=f"Активен: {p.address}")
            bits = ["через локальный шлюз", p.scheme_ru]
            if p.country:
                bits.append(p.country)
            if p.latency_ms is not None:
                bits.append(f"{p.latency_ms} мс")
            bits.append(ANON_RU.get(p.anonymity, "—"))
            if self.core.rotator.enabled:
                bits.append("автопереключение")
            self.status_sub.configure(text=" · ".join(bits))
            self.btn_power.configure(text="Выключить прокси", fg_color=self.pal["red_dark"],
                                     hover_color=self.pal["red"])
        self.tray.set_state(p is not None,
                            f"{APP_TITLE}: {p.address if p else 'прокси выключен'}")

    def _log(self, text: str, level: str = "info") -> None:
        stamp = time.strftime("%H:%M:%S")
        mark = {"info": "·", "ok": "+", "warn": "!", "error": "x"}.get(level, "·")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"{stamp}  {mark}  {text}\n")
        if int(self.log_box.index("end-1c").split(".")[0]) > 600:
            self.log_box.delete("1.0", "200.0")
        if self.core.settings.get("ui.auto_scroll_log", True):
            self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _set_busy(self, busy: bool) -> None:
        self.btn_stop.configure(state="normal" if busy else "disabled",
                                fg_color=self.pal["red_dark"] if busy else self.pal["panel2"],
                                text_color="#ffffff" if busy else self.pal["grey"])
        for b in (self.btn_fetch, self.btn_check, self.btn_check_sel):
            b.configure(state="disabled" if busy else "normal")
        self.btn_fetch.configure(fg_color=self.pal["panel2"] if busy else self.pal["accent"],
                                 text_color=self.pal["grey"] if busy else "#ffffff")
        for b in (self.btn_check, self.btn_check_sel):
            b.configure(fg_color=self.pal["panel2"],
                        text_color=self.pal["grey"] if busy else self.pal["fg"])

    # ==================== действия ====================
    def do_fetch(self) -> None:
        if self.core.fetching:
            return
        if self.core.fetch_sources():
            self._set_busy(True)
            self._log("Загружаю списки прокси из сети…")
            self.lbl_progress.configure(text="загрузка списков…")

    def do_check_all(self) -> None:
        proxies = self.table.visible_proxies() or self.core.store.all()
        if not proxies:
            messagebox.showinfo(APP_TITLE, "Список пуст. Нажмите «Найти прокси» или добавьте серверы вручную.")
            return
        if len(proxies) > 3000 and not messagebox.askyesno(
                APP_TITLE, f"Проверить {len(proxies)} прокси? Это может занять несколько минут."):
            return
        self._start_check(proxies)

    def do_check_selected(self) -> None:
        sel = self.table.selected()
        if not sel:
            messagebox.showinfo(APP_TITLE, "Сначала выделите строки в таблице (Ctrl/Shift + клик).")
            return
        self._start_check(sel)

    def _start_check(self, proxies: list[Proxy]) -> None:
        if self.core.checking:
            messagebox.showinfo(APP_TITLE, "Проверка уже идёт. Нажмите «Стоп», чтобы прервать.")
            return
        if self.core.check(proxies):
            self._check_started = time.time()
            self._set_busy(True)
            self.progress.set(0)
            self._log(f"Проверка {len(proxies)} прокси, потоков: {self.core.settings.get('checker.workers')}")

    def do_stop(self) -> None:
        self.core.stop_check()
        self.core.stop_fetch()
        self._log("Останавливаю…", "warn")

    def do_power(self) -> None:
        if self.core.rotator.active is not None:
            self.core.deactivate()
            return
        p = self.table.first_selected() or self.core.best_proxy()
        if p is None:
            messagebox.showinfo(APP_TITLE, "Нет рабочих прокси. Сначала нажмите «Найти прокси» и «Проверить все».")
            return
        self.apply_proxy(p)

    def do_apply_selected(self) -> None:
        p = self.table.first_selected()
        if p:
            self.apply_proxy(p)

    def apply_proxy(self, p: Proxy) -> None:
        self.core.activate(p)

    def do_next(self) -> None:
        if not self.core.rotator.switch_now("кнопка «Следующий»"):
            messagebox.showinfo(APP_TITLE, "Нет других рабочих прокси под текущие фильтры автопереключения.")

    def do_toggle_rotation(self) -> None:
        enabled = bool(self.rot_switch.get())
        self.core.toggle_rotation(enabled)
        self._log("Автопереключение " + ("включено" if enabled else "выключено"),
                  "ok" if enabled else "info")

    def _interval_changed(self, value: str) -> None:
        sec = INTERVAL_MAP.get(value, 60)
        self.core.settings.set("rotation.interval_sec", sec)
        self.core.settings.save()
        self._log(f"Интервал автопереключения: {sec} с")

    def do_add(self) -> None:
        AddProxyDialog(self, self.core, self.pal, self.f_ui, on_done=self.refresh_view)

    def do_import(self) -> None:
        ImportDialog(self, self.core, self.pal, self.f_ui, on_done=self.refresh_view)

    def do_export(self) -> None:
        ExportDialog(self, self.core, self.pal, self.f_ui, table=self.table)

    def do_delete(self) -> None:
        sel = self.table.selected()
        if not sel:
            return
        if self.core.settings.get("ui.confirm_delete", True):
            if not messagebox.askyesno(APP_TITLE, f"Удалить {len(sel)} прокси из списка?"):
                return
        keys = [p.key for p in sel]
        self.core.store.remove(keys)
        self.table.remove_keys(keys)
        self.core.store.save(force=True)
        self._update_counts()
        self._update_folder_buttons()
        self._log(f"Удалено: {len(keys)}")

    def do_clean_dead(self) -> None:
        n = self.core.store.remove_where(lambda p: p.status == DEAD)
        self.core.store.save(force=True)
        self.refresh_view()
        self._log(f"Удалено нерабочих: {n}", "ok")

    def do_favorite(self) -> None:
        sel = self.table.selected()
        if not sel:
            return
        state = not sel[0].favorite
        for p in sel:
            p.favorite = state
            self.table.update_row(p)
        self.core.store.touch()
        self.core.store.save()
        self._update_folder_buttons()

    def _copy(self, what: str) -> None:
        sel = self.table.selected()
        if not sel:
            return
        text = "\n".join(p.address if what == "addr" else p.display_url() for p in sel)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._log(f"Скопировано в буфер: {len(sel)} шт.")

    def do_settings(self) -> None:
        SettingsDialog(self, self.core, self.pal, self.f_ui, on_saved=self._settings_saved)

    def _settings_saved(self) -> None:
        self.hide_dead_var.set(bool(self.core.settings.get("ui.hide_dead", False)))
        self.core.geo.enabled = bool(self.core.settings.get("geo.enabled", True))
        self.refresh_view()
        self._update_header()
        self._log("Настройки сохранены", "ok")

    def do_about(self) -> None:
        AboutDialog(self, self.pal, self.f_ui)

    # ==================== события ядра ====================
    def _pump(self) -> None:
        if self._quitting:
            return
        try:
            handled = 0
            while handled < 160:
                try:
                    ev = self.core.events.get_nowait()
                except queue.Empty:
                    break
                handled += 1
                self._handle(ev)
            now = time.time()
            # Схлопываем частые результаты: обновляем таблицу пакетно, а не на каждый ответ.
            if self._pending_check_rows and now - self._last_check_rows_flush >= 0.25:
                batch = list(self._pending_check_rows.values())[:40]
                for proxy in batch:
                    self.table.update_row(proxy)
                for proxy in batch:
                    self._pending_check_rows.pop(proxy.key, None)
                self.table.resort()
                self._last_check_rows_flush = now
            if self._pending_refresh and now >= self._pending_refresh:
                self.refresh_view()
            if now - self._last_counters > 0.6:
                self._last_counters = now
                self._update_counts()
                self._update_folder_buttons()
                self._update_progress_label()
            if now - self._last_history_refresh > 2.5:
                self._last_history_refresh = now
                self._refresh_history_view()
            self.core.periodic_save()
        except Exception as e:
            self._log(f"Внутренняя ошибка интерфейса: {e}", "error")
        self.after(80, self._pump)

    def _refresh_history_view(self) -> None:
        rows = self.core.history.recent(80)
        lines = []
        for item in reversed(rows):
            stamp = time.strftime("%d.%m %H:%M:%S", time.localtime(item.get("ts", 0) or 0))
            kind = {"check": "Проверка", "activated": "Включение",
                    "deactivated": "Отключение", "health": "Контроль"}.get(item.get("type"), item.get("type", "Событие"))
            quality = f" · {item['quality']}/100" if item.get("quality") is not None else ""
            latency = f" · {item['latency_ms']} мс" if item.get("latency_ms") is not None else ""
            detail = item.get("error") or item.get("detail") or ""
            lines.append(f"{stamp}  {kind:10}  {item.get('proxy') or '—'}  {item.get('status') or ''}{quality}{latency}  {detail}")
        self.history_text.configure(state="normal")
        self.history_text.delete("1.0", "end")
        self.history_text.insert("1.0", "\n".join(lines) if lines else "История пока пуста.")
        self.history_text.configure(state="disabled")

        checks = [x for x in rows if x.get("type") == "check"][-30:]
        canvas = self.history_canvas
        canvas.delete("all")
        width = max(120, int(canvas.winfo_width()))
        height = max(70, int(canvas.winfo_height()))
        canvas.create_line(8, height - 18, width - 8, height - 18, fill=self.pal["border"])
        if not checks:
            canvas.create_text(width // 2, height // 2, text="Нет проверок", fill=self.pal["grey"])
            return
        gap = 3
        bar_w = max(3, (width - 20 - gap * (len(checks) - 1)) // len(checks))
        for i, item in enumerate(checks):
            score = max(0, min(100, int(item.get("quality") or 0)))
            bar_h = max(2, int((height - 32) * score / 100))
            x0 = 10 + i * (bar_w + gap)
            color = self.pal["green"] if item.get("status") == "alive" else self.pal["red"]
            canvas.create_rectangle(x0, height - 18 - bar_h, x0 + bar_w, height - 18,
                                    fill=color, outline="")
        canvas.create_text(10, 5, anchor="nw", text="100", fill=self.pal["grey"])
        canvas.create_text(10, height - 16, anchor="sw", text="0", fill=self.pal["grey"])

    def _schedule_refresh(self, delay: float = 1.2) -> None:
        self._pending_refresh = time.time() + delay

    def _finish_check_refresh(self) -> None:
        # Avoid rebuilding 2,500 Treeview rows after a scan in the default view.
        if self.folder == "all" and not self.hide_dead_var.get() and not self.search_var.get().strip():
            for proxy in list(self._pending_check_rows.values()):
                self.table.update_row(proxy)
            self._pending_check_rows.clear()
            self.table.resort()
            self._update_counts()
            self._update_folder_buttons()
        else:
            self._pending_check_rows.clear()
            self.refresh_view()

    def _update_progress_label(self) -> None:
        done, total, alive = self._progress
        if total and done < total:
            speed = done / max(0.5, time.time() - self._check_started)
            self.lbl_progress.configure(text=f"проверено {done}/{total} · рабочих {alive} · {speed:.0f} прокси/с")
        elif total:
            self.lbl_progress.configure(text=f"проверено {done}/{total} · рабочих {alive}")

    def _handle(self, ev) -> None:
        k, d = ev.kind, ev.data
        if k == "source_done":
            src = d.get("source")
            if d.get("error"):
                self._log(f"{src.name}: {d['error']}", "warn")
            else:
                self._log(f"{src.name}: получено {d.get('found', 0)}, новых {d.get('added', 0)}", "ok")
            # Keep the existing table untouched while sources are downloading.
            # The completed batch is rendered once in the fetch_done handler.
        elif k == "fetch_done":
            self._set_busy(self.core.checking)
            self._log(f"Поиск завершён: найдено {d.get('found', 0)}, добавлено {d.get('added', 0)}. "
                      f"Всего в базе: {len(self.core.store)}", "ok")
            self.refresh_view()
            self.lbl_progress.configure(text="списки загружены")
            # Поиск только загружает списки. Проверка выполняется отдельно
            # и только по явной команде пользователя «Проверить все».
        elif k == "check_start":
            self._progress = (0, d.get("total", 0), 0)
            self.progress.set(0)
        elif k == "result":
            p = d.get("proxy")
            if p is not None:
                # Последнее состояние каждого прокси заменяет предыдущие события.
                self._pending_check_rows[p.key] = p
                if self._selected is not None and p.key == self._selected.key:
                    self._update_details(p)
            self._progress = (d.get("done", 0), d.get("total", 0), d.get("alive", 0))
            total = d.get("total") or 1
            done = d.get("done", 0)
            if done == total or done % 10 == 0:
                self.progress.set(min(1.0, done / total))
        elif k == "check_done":
            self._set_busy(self.core.fetching)
            self.progress.set(1)
            self._progress = (d.get("done", 0), d.get("total", 0), d.get("alive", 0))
            self._log(f"{d.get('message')}: проверено {d.get('done')}, рабочих {d.get('alive')}", "ok")
            self._finish_check_refresh()
        elif k == "activated":
            p = d.get("proxy")
            self.table.set_active(p.key if p else None)
            self._update_header()
            self._log(f"Прокси включён: {p.display_url() if p else ''} — {d.get('detail', '')}", "ok")
        elif k == "deactivated":
            self.table.set_active(None)
            self._update_header()
            self._log(d.get("message", "Прокси выключен"), "warn")
        elif k == "rotation":
            (self.rot_switch.select if d.get("enabled") else self.rot_switch.deselect)()
            self._update_header()
        elif k == "health":
            p = d.get("proxy")
            if p is not None:
                self.table.update_row(p)
                self.table.resort()
                self._update_header()
            if not d.get("ok"):
                self._log(d.get("message", ""), "warn")
        elif k == "geo":
            self._schedule_refresh(2.0)
        elif k == "log":
            self._log(d.get("message", ""))
        elif k == "error":
            self._log(d.get("message", "Ошибка"), "error")
            messagebox.showerror(APP_TITLE, d.get("message", "Ошибка"))
        elif k == "tray_show":
            self.deiconify()
            self.lift()
            self.focus_force()
        elif k == "tray_toggle":
            self.after(0, self.do_power)
        elif k == "tray_next":
            self.after(0, lambda: self.core.rotator.switch_now("из трея"))
        elif k == "tray_rotation":
            self.after(0, lambda: self.core.toggle_rotation(not self.core.rotator.enabled))
        elif k == "tray_quit":
            self.after(0, self.quit_app)

    # ==================== закрытие ====================
    def _on_close(self) -> None:
        if self.tray.available and self.core.settings.get("windows.minimize_to_tray", True):
            self.withdraw()
            self._log("Свёрнуто в трей. Выход — через меню иконки.")
            return
        self.quit_app()

    def quit_app(self) -> None:
        if self._quitting:
            return
        if self.core.gateway.running and not messagebox.askyesno(
            APP_TITLE,
            "При полном выходе локальный шлюз будет закрыт. Если расширение настроено на "
            f"{self.core.gateway.host}:{self.core.gateway.port}, браузер потеряет соединение через него. "
            "Для постоянной работы оставьте приложение в трее.\n\nВсё равно выйти?",
            parent=self,
        ):
            return
        self._quitting = True
        self._log("Завершение работы…")
        try:
            shutdown_ok = bool(self.core.shutdown())
        except Exception as exc:
            shutdown_ok = False
            self.core.last_shutdown_error = str(exc)
        if not shutdown_ok:
            self._quitting = False
            self.deiconify()
            messagebox.showwarning(
                APP_TITLE,
                "Не удалось безопасно восстановить системный прокси Windows. "
                "Приложение оставлено открытым, чтобы можно было повторить попытку.\n\n"
                + (self.core.last_shutdown_error or "Причина не подтверждена."),
                parent=self,
            )
            return
        self.tray.stop()
        self.after(50, self.destroy)
