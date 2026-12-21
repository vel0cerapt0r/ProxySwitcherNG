"""Диалоги: добавление, импорт, экспорт, настройки, справка."""
from __future__ import annotations

import time
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Callable, Optional

import customtkinter as ctk

from ..config import APP_TITLE, APP_VERSION, data_dir
from ..models import parse_text
from ..sources import Source, default_sources, guess_kind, save_sources
from ..fetcher import http_get
from ..sources import parse_source_payload


class BaseDialog(ctk.CTkToplevel):
    def __init__(self, master, pal: dict, font, title: str, size: str = "560x420"):
        super().__init__(master)
        self.pal = pal
        self.f = font
        self.f_small = ctk.CTkFont(size=font.cget("size") - 1)
        self.f_bold = ctk.CTkFont(size=font.cget("size"), weight="bold")
        self.title(title)
        self.geometry(size)
        self.configure(fg_color=pal["bg"])
        self.transient(master)
        self.resizable(True, True)
        self.after(150, self._grab)
        self.protocol("WM_DELETE_WINDOW", self.close)

    def _grab(self) -> None:
        try:
            self.grab_set()
            self.lift()
            self.focus_force()
        except tk.TclError:
            pass

    def close(self) -> None:
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()

    def btn(self, master, text, command, kind="normal", width=130):
        colors = {
            "normal": (self.pal["panel2"], self.pal["border"], self.pal["fg"]),
            "primary": (self.pal["accent"], self.pal["accent_hover"], "#ffffff"),
            "ghost": ("transparent", self.pal["panel2"], self.pal["dim"]),
            "red": (self.pal["red_dark"], self.pal["red"], "#ffffff"),
        }
        fg, hover, txt = colors[kind]
        return ctk.CTkButton(master, text=text, command=command, font=self.f_small,
                             fg_color=fg, hover_color=hover, text_color=txt,
                             height=32, width=width, corner_radius=8)

    def header(self, text: str, sub: str = "") -> ctk.CTkFrame:
        box = ctk.CTkFrame(self, fg_color="transparent")
        box.pack(fill="x", padx=16, pady=(14, 6))
        ctk.CTkLabel(box, text=text, font=self.f_bold, text_color=self.pal["fg"]).pack(anchor="w")
        if sub:
            ctk.CTkLabel(box, text=sub, font=self.f_small, text_color=self.pal["dim"],
                         justify="left", wraplength=680).pack(anchor="w", pady=(2, 0))
        return box

    def bottom(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=16, pady=12)
        return bar


# ---------------------------------------------------------------- добавить
class AddProxyDialog(BaseDialog):
    def __init__(self, master, core, pal, font, on_done: Callable[[], None]):
        super().__init__(master, pal, font, "Добавить прокси", "620x460")
        self.core = core
        self.on_done = on_done
        self.header("Добавить прокси вручную",
                    "По одному в строке. Поддерживаются форматы:\n"
                    "1.2.3.4:8080   ·   socks5://user:pass@1.2.3.4:1080   ·   1.2.3.4:3128:user:pass")
        self.box = ctk.CTkTextbox(self, font=self.f_small, fg_color=pal["panel"],
                                  text_color=pal["fg"], border_width=1, border_color=pal["border"])
        self.box.pack(fill="both", expand=True, padx=16, pady=6)
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=16)
        ctk.CTkLabel(row, text="Тип по умолчанию:", font=self.f_small,
                     text_color=pal["dim"]).pack(side="left")
        self.scheme = ctk.CTkOptionMenu(row, values=["http", "https", "socks4", "socks5"],
                                        width=110, font=self.f_small, fg_color=pal["panel2"],
                                        button_color=pal["border"])
        self.scheme.pack(side="left", padx=8)
        self.check_now = ctk.CTkCheckBox(row, text="сразу проверить", font=self.f_small,
                                         text_color=pal["fg"], fg_color=pal["accent"])
        self.check_now.select()
        self.check_now.pack(side="left", padx=12)
        bar = self.bottom()
        self.btn(bar, "Отмена", self.close, "ghost", 100).pack(side="right")
        self.btn(bar, "Добавить", self._add, "primary", 130).pack(side="right", padx=8)

    def _add(self) -> None:
        text = self.box.get("1.0", "end").strip()
        if not text:
            self.close()
            return
        items = parse_text(text, default_scheme=self.scheme.get())
        if not items:
            messagebox.showwarning(APP_TITLE, "Не распознано ни одного адреса.", parent=self)
            return
        for p in items:
            p.source = "Вручную"
            p.manual = True
        added = self.core.store.add_many(items)
        self.core.store.save(force=True)
        if self.check_now.get():
            self.core.check(items)
        self.on_done()
        self.close()


# ---------------------------------------------------------------- импорт
class ImportDialog(BaseDialog):
    def __init__(self, master, core, pal, font, on_done: Callable[[], None]):
        super().__init__(master, pal, font, "Импорт списка прокси", "640x460")
        self.core = core
        self.on_done = on_done
        self.header("Импорт прокси", "Из файла, по ссылке или простым вставлением текста.")
        tabs = ctk.CTkTabview(self, fg_color=pal["panel"], segmented_button_fg_color=pal["panel2"],
                              segmented_button_selected_color=pal["accent"],
                              segmented_button_unselected_color=pal["panel2"],
                              text_color=pal["fg"])
        tabs.pack(fill="both", expand=True, padx=16, pady=6)
        t_file = tabs.add("Файл")
        t_url = tabs.add("Ссылка")
        t_text = tabs.add("Текст")

        self.file_path = tk.StringVar()
        ctk.CTkLabel(t_file, text="TXT / CSV со списком ip:port", font=self.f_small,
                     text_color=pal["dim"]).pack(anchor="w", pady=(8, 4))
        row = ctk.CTkFrame(t_file, fg_color="transparent")
        row.pack(fill="x")
        self.btn(row, "Выбрать файл…", self._pick_file, "normal", 140).pack(side="left")
        ctk.CTkLabel(row, textvariable=self.file_path, font=self.f_small,
                     text_color=pal["dim"], wraplength=420).pack(side="left", padx=10)
        self.btn(t_file, "Импортировать файл", self._import_file, "primary", 180).pack(anchor="w", pady=14)

        ctk.CTkLabel(t_url, text="URL списка (txt со строками ip:port)", font=self.f_small,
                     text_color=pal["dim"]).pack(anchor="w", pady=(8, 4))
        self.url_var = tk.StringVar()
        ctk.CTkEntry(t_url, textvariable=self.url_var, font=self.f_small, fg_color=pal["bg"],
                     border_color=pal["border"], text_color=pal["fg"]).pack(fill="x")
        row2 = ctk.CTkFrame(t_url, fg_color="transparent")
        row2.pack(fill="x", pady=10)
        ctk.CTkLabel(row2, text="Тип:", font=self.f_small, text_color=pal["dim"]).pack(side="left")
        self.url_kind = ctk.CTkOptionMenu(row2, values=["http", "https", "socks4", "socks5", "mixed", "geonode"],
                                          width=110, font=self.f_small, fg_color=pal["panel2"],
                                          button_color=pal["border"])
        self.url_kind.pack(side="left", padx=8)
        self.save_source = ctk.CTkCheckBox(row2, text="добавить в источники", font=self.f_small,
                                           text_color=pal["fg"], fg_color=pal["accent"])
        self.save_source.select()
        self.save_source.pack(side="left", padx=10)
        self.btn(t_url, "Загрузить", self._import_url, "primary", 140).pack(anchor="w")

        self.text_box = ctk.CTkTextbox(t_text, font=self.f_small, fg_color=pal["bg"],
                                       text_color=pal["fg"], border_width=1, border_color=pal["border"])
        self.text_box.pack(fill="both", expand=True, pady=(8, 6))
        self.btn(t_text, "Импортировать текст", self._import_text, "primary", 180).pack(anchor="w")

        bar = self.bottom()
        self.btn(bar, "Закрыть", self.close, "ghost", 100).pack(side="right")

    def _pick_file(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Файл со списком прокси",
                                          filetypes=[("Текстовые списки", "*.txt *.csv *.list"), ("Все файлы", "*.*")])
        if path:
            self.file_path.set(path)

    def _finish(self, n: int, total: int) -> None:
        self.core.store.save(force=True)
        self.on_done()
        messagebox.showinfo(APP_TITLE, f"Распознано {total}, добавлено новых: {n}", parent=self)
        self.close()

    def _import_file(self) -> None:
        path = self.file_path.get()
        if not path:
            messagebox.showwarning(APP_TITLE, "Выберите файл.", parent=self)
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            messagebox.showerror(APP_TITLE, str(e), parent=self)
            return
        items = parse_text(text)
        for p in items:
            p.source = "Импорт: " + path.split("/")[-1].split("\\")[-1]
        self._finish(self.core.store.add_many(items), len(items))

    def _import_url(self) -> None:
        url = self.url_var.get().strip()
        if not url.startswith("http"):
            messagebox.showwarning(APP_TITLE, "Укажите ссылку http(s)://…", parent=self)
            return
        try:
            raw = http_get(url, timeout=25)
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Не удалось скачать: {e}", parent=self)
            return
        kind = self.url_kind.get()
        name = url.split("/")[2][:40]
        items = parse_source_payload(raw.decode("utf-8", "replace"), kind, name)
        n = self.core.store.add_many(items)
        if self.save_source.get():
            src = Source(id=f"user_{int(time.time())}", name=name, url=url, kind=kind,
                         enabled=True, builtin=False, last_count=len(items), last_status="OK",
                         last_fetch=time.time())
            self.core.sources.append(src)
            save_sources(self.core.settings, self.core.sources)
        self._finish(n, len(items))

    def _import_text(self) -> None:
        text = self.text_box.get("1.0", "end").strip()
        items = parse_text(text)
        for p in items:
            p.source = "Импорт (текст)"
        self._finish(self.core.store.add_many(items), len(items))


# ---------------------------------------------------------------- экспорт
class ExportDialog(BaseDialog):
    SCOPES = ["Только рабочие", "Все прокси", "Видимые (текущий фильтр)", "Выделенные строки"]
    FORMATS = {"TXT — ip:port": "txt", "TXT — scheme://ip:port": "url",
               "CSV — все поля (;)": "csv", "JSON — полная информация": "json"}

    def __init__(self, master, core, pal, font, table):
        super().__init__(master, pal, font, "Экспорт списка", "560x330")
        self.core = core
        self.table = table
        self.header("Экспорт прокси", "Сохраните список в файл или скопируйте в буфер обмена.")
        box = ctk.CTkFrame(self, fg_color=pal["panel"], corner_radius=10,
                           border_width=1, border_color=pal["border"])
        box.pack(fill="x", padx=16, pady=6)
        ctk.CTkLabel(box, text="Что выгрузить:", font=self.f_small,
                     text_color=pal["dim"]).pack(anchor="w", padx=14, pady=(12, 2))
        self.scope = ctk.CTkOptionMenu(box, values=self.SCOPES, font=self.f_small, width=320,
                                       fg_color=pal["panel2"], button_color=pal["border"],
                                       command=lambda _v: self._count())
        self.scope.pack(anchor="w", padx=14)
        ctk.CTkLabel(box, text="Формат:", font=self.f_small,
                     text_color=pal["dim"]).pack(anchor="w", padx=14, pady=(10, 2))
        self.fmt = ctk.CTkOptionMenu(box, values=list(self.FORMATS), font=self.f_small, width=320,
                                     fg_color=pal["panel2"], button_color=pal["border"])
        self.fmt.pack(anchor="w", padx=14, pady=(0, 12))
        self.lbl = ctk.CTkLabel(self, text="", font=self.f_small, text_color=pal["dim"])
        self.lbl.pack(anchor="w", padx=18)
        bar = self.bottom()
        self.btn(bar, "Закрыть", self.close, "ghost", 100).pack(side="right")
        self.btn(bar, "Копировать", self._copy, "normal", 120).pack(side="right", padx=8)
        self.btn(bar, "Сохранить в файл…", self._save, "primary", 170).pack(side="right")
        self._count()

    def _selected(self) -> list:
        s = self.scope.get()
        if s == self.SCOPES[0]:
            return self.core.store.alive()
        if s == self.SCOPES[1]:
            return self.core.store.all()
        if s == self.SCOPES[2]:
            return self.table.visible_proxies()
        return self.table.selected()

    def _count(self) -> None:
        self.lbl.configure(text=f"Будет выгружено: {len(self._selected())} шт.")

    def _payload(self) -> str:
        return self.core.store.export(self._selected(), self.FORMATS[self.fmt.get()])

    def _copy(self) -> None:
        text = self._payload()
        if not text:
            messagebox.showinfo(APP_TITLE, "Нечего экспортировать.", parent=self)
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        messagebox.showinfo(APP_TITLE, "Список скопирован в буфер обмена.", parent=self)

    def _save(self) -> None:
        fmt = self.FORMATS[self.fmt.get()]
        ext = {"txt": ".txt", "url": ".txt", "csv": ".csv", "json": ".json"}[fmt]
        path = filedialog.asksaveasfilename(parent=self, defaultextension=ext,
                                            initialfile=f"proxies{ext}",
                                            filetypes=[("Файл списка", "*" + ext), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self._payload())
        except OSError as e:
            messagebox.showerror(APP_TITLE, str(e), parent=self)
            return
        messagebox.showinfo(APP_TITLE, f"Сохранено: {path}", parent=self)
        self.close()


# ---------------------------------------------------------------- настройки
class SettingsDialog(BaseDialog):
    def __init__(self, master, core, pal, font, on_saved: Callable[[], None]):
        super().__init__(master, pal, font, "Настройки", "860x640")
        self.core = core
        self.st = core.settings
        self.on_saved = on_saved
        self.vars: dict[str, tk.Variable] = {}
        self.src_vars: dict[str, tk.BooleanVar] = {}
        self.header("Настройки", "Все параметры сохраняются автоматически в профиль пользователя.")
        self.tabs = ctk.CTkTabview(self, fg_color=pal["panel"], segmented_button_fg_color=pal["panel2"],
                                   segmented_button_selected_color=pal["accent"],
                                   segmented_button_unselected_color=pal["panel2"],
                                   text_color=pal["fg"])
        self.tabs.pack(fill="both", expand=True, padx=16, pady=6)
        self._tab_checker(self.tabs.add("Проверка"))
        self._tab_sources(self.tabs.add("Источники"))
        self._tab_rotation(self.tabs.add("Автопереключение"))
        self._tab_windows(self.tabs.add("Windows"))
        self._tab_view(self.tabs.add("Вид"))
        bar = self.bottom()
        self.btn(bar, "Отмена", self.close, "ghost", 100).pack(side="right")
        self.btn(bar, "Сохранить", self._save, "primary", 140).pack(side="right", padx=8)

    # ---- helpers ----
    def _scroll(self, tab):
        f = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        f.pack(fill="both", expand=True)
        return f

    def _check(self, parent, key: str, text: str, hint: str = ""):
        var = tk.BooleanVar(value=bool(self.st.get(key, False)))
        self.vars[key] = var
        cb = ctk.CTkCheckBox(parent, text=text, variable=var, font=self.f_small,
                             text_color=self.pal["fg"], fg_color=self.pal["accent"],
                             hover_color=self.pal["accent_hover"])
        cb.pack(anchor="w", pady=3)
        if hint:
            ctk.CTkLabel(parent, text=hint, font=self.f_small, text_color=self.pal["grey"],
                         justify="left", wraplength=740).pack(anchor="w", padx=26)
        return cb

    def _slider(self, parent, key: str, text: str, lo: int, hi: int, steps: int = 20, suffix: str = ""):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=(8, 0))
        val = int(self.st.get(key, lo))
        var = tk.IntVar(value=val)
        self.vars[key] = var
        lbl = ctk.CTkLabel(row, text=f"{text}: {val}{suffix}", font=self.f_small,
                           text_color=self.pal["fg"], anchor="w")
        lbl.pack(anchor="w")
        s = ctk.CTkSlider(parent, from_=lo, to=hi, number_of_steps=steps, variable=var,
                          progress_color=self.pal["accent"], button_color=self.pal["accent"],
                          button_hover_color=self.pal["accent_hover"], fg_color=self.pal["panel2"],
                          command=lambda v: lbl.configure(text=f"{text}: {int(v)}{suffix}"))
        s.pack(fill="x", pady=(2, 4))
        return s

    def _entry(self, parent, key: str, text: str, width: int = 620):
        ctk.CTkLabel(parent, text=text, font=self.f_small,
                     text_color=self.pal["dim"]).pack(anchor="w", pady=(8, 2))
        var = tk.StringVar(value=str(self.st.get(key, "")))
        self.vars[key] = var
        e = ctk.CTkEntry(parent, textvariable=var, font=self.f_small, width=width,
                         fg_color=self.pal["bg"], border_color=self.pal["border"],
                         text_color=self.pal["fg"])
        e.pack(anchor="w", fill="x")
        return e

    def _option(self, parent, key: str, text: str, values: list[str]):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=(8, 0))
        ctk.CTkLabel(row, text=text, font=self.f_small,
                     text_color=self.pal["dim"]).pack(side="left")
        var = tk.StringVar(value=str(self.st.get(key, values[0])))
        self.vars[key] = var
        m = ctk.CTkOptionMenu(row, values=values, variable=var, font=self.f_small, width=170,
                              fg_color=self.pal["panel2"], button_color=self.pal["border"])
        m.pack(side="left", padx=10)
        return m

    # ---- вкладки ----
    def _tab_checker(self, tab) -> None:
        f = self._scroll(tab)
        self._slider(f, "checker.workers", "Потоков проверки", 4, 64, 60)
        ctk.CTkLabel(f, text="Больше потоков — быстрее, но выше нагрузка на сеть. Для стабильной работы ограничено 64 потоками; обычно достаточно 24–48.",
                     font=self.f_small, text_color=self.pal["grey"], wraplength=740,
                     justify="left").pack(anchor="w")
        self._slider(f, "checker.timeout_ms", "Таймаут", 2000, 30000, 28, " мс")
        self._option(f, "checker.retries", "Повторов для ранее живых:", ["0", "1", "2"])
        self._check(f, "checker.auto_detect_type", "Автоопределение типа (HTTP → SOCKS5 → SOCKS4 → HTTPS)")
        self._check(f, "checker.check_https", "Проверять HTTPS (CONNECT + TLS)")
        self._check(f, "checker.check_anonymity", "Определять анонимность и внешний IP")
        self._check(f, "checker.check_post", "Проверять поддержку POST")
        self._check(f, "checker.measure_speed", "Замерять скорость скачивания (медленнее)")
        self._check(f, "checker.verify_tls", "Проверять TLS-сертификаты сайтов",
                    "Отключите, если прокси подменяют сертификаты и вы это допускаете.")
        self._check(f, "geo.enabled", "Определять страну/город/провайдера (ip-api.com)")
        self._check(f, "fetch.auto_check", "Автоматически проверять прокси после поиска",
                    "Кнопка «Найти прокси» сразу запускает проверку свежего списка.")
        ctk.CTkLabel(f, text="Тестовые цели", font=self.f_bold,
                     text_color=self.pal["fg"]).pack(anchor="w", pady=(14, 0))
        self._entry(f, "targets.http_url", "HTTP-цель (быстрая, отвечает 204):")
        self._entry(f, "targets.https_url", "HTTPS-цель (проверка CONNECT):")
        self._entry(f, "targets.post_url", "Цель для POST:")
        self._entry(f, "targets.speed_url", "Файл для замера скорости:")
        ctk.CTkLabel(f, text="Judge-сервисы (по одному в строке) — показывают заголовки и внешний IP:",
                     font=self.f_small, text_color=self.pal["dim"]).pack(anchor="w", pady=(8, 2))
        self.judges = ctk.CTkTextbox(f, height=80, font=self.f_small, fg_color=self.pal["bg"],
                                     text_color=self.pal["fg"], border_width=1,
                                     border_color=self.pal["border"])
        self.judges.pack(fill="x")
        self.judges.insert("1.0", "\n".join(self.st.get("targets.judges", [])))

    def _tab_sources(self, tab) -> None:
        schedule = self._scroll(tab)
        self._check(schedule, "fetch.auto_refresh", "Автоматически обновлять списки прокси",
                    "Программа будет периодически загружать включённые источники, пока она запущена. "
                    "Первое обновление выполняется после выбранного интервала.")
        self._slider(schedule, "fetch.refresh_interval_min", "Интервал обновления", 15, 360, 23, " мин")
        top = ctk.CTkFrame(schedule, fg_color="transparent")
        top.pack(fill="x", pady=(6, 4))
        self.btn(top, "+ Добавить источник", self._add_source, "primary", 170).pack(side="left")
        self.btn(top, "Включить все", lambda: self._mass_sources(True), "normal", 120).pack(side="left", padx=6)
        self.btn(top, "Выключить все", lambda: self._mass_sources(False), "normal", 130).pack(side="left")
        self.btn(top, "Вернуть встроенные", self._reset_sources, "ghost", 160).pack(side="left", padx=6)
        self.src_frame = ctk.CTkScrollableFrame(schedule, fg_color="transparent", height=330)
        self.src_frame.pack(fill="both", expand=True, pady=(8, 0))
        self._render_sources()

    def _render_sources(self) -> None:
        for child in self.src_frame.winfo_children():
            child.destroy()
        self.src_vars.clear()
        for s in self.core.sources:
            row = ctk.CTkFrame(self.src_frame, fg_color=self.pal["panel2"], corner_radius=8)
            row.pack(fill="x", pady=3)
            var = tk.BooleanVar(value=s.enabled)
            self.src_vars[s.id] = var
            ctk.CTkCheckBox(row, text="", variable=var, width=24,
                            fg_color=self.pal["accent"]).pack(side="left", padx=(8, 2), pady=6)
            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(info, text=f"{s.name}   [{s.kind}]", font=self.f_small,
                         text_color=self.pal["fg"], anchor="w").pack(anchor="w")
            status = s.last_status or "ещё не загружался"
            ctk.CTkLabel(info, text=f"{s.url[:95]}   ·   {status}"
                                    f"{'  ·  ' + str(s.last_count) + ' шт.' if s.last_count else ''}",
                         font=ctk.CTkFont(size=self.f_small.cget("size") - 1),
                         text_color=self.pal["grey"], anchor="w").pack(anchor="w")
            self.btn(row, "Изм.", lambda src=s: self._edit_source(src), "ghost", 48).pack(side="right", padx=2)
            self.btn(row, "Удал.", lambda src=s: self._del_source(src), "ghost", 52).pack(side="right", padx=(2, 8))

    def _add_source(self) -> None:
        SourceEditDialog(self, self.pal, self.f_small, None, self._source_changed)

    def _edit_source(self, src: Source) -> None:
        SourceEditDialog(self, self.pal, self.f_small, src, self._source_changed)

    def _del_source(self, src: Source) -> None:
        self.core.sources = [s for s in self.core.sources if s.id != src.id]
        save_sources(self.core.settings, self.core.sources)
        self._render_sources()

    def _source_changed(self) -> None:
        save_sources(self.core.settings, self.core.sources)
        self._render_sources()

    def _mass_sources(self, state: bool) -> None:
        for s in self.core.sources:
            s.enabled = state
        self._source_changed()

    def _reset_sources(self) -> None:
        if messagebox.askyesno(APP_TITLE, "Заменить список источников встроенным набором?", parent=self):
            self.core.sources = default_sources()
            self._source_changed()

    def _tab_rotation(self, tab) -> None:
        f = self._scroll(tab)
        ctk.CTkLabel(f, text="Автопереключение выбирает самый быстрый живой прокси под фильтры ниже.",
                     font=self.f_small, text_color=self.pal["grey"], wraplength=740,
                     justify="left").pack(anchor="w", pady=(6, 4))
        self._slider(f, "rotation.interval_sec", "Менять прокси каждые", 10, 900, 89, " с")
        self._slider(f, "rotation.max_latency_ms", "Максимальная задержка", 200, 10000, 49, " мс")
        self._option(f, "rotation.min_anonymity", "Минимальная анонимность:",
                     ["unknown", "transparent", "anonymous", "elite"])
        self._entry(f, "rotation.countries_str", "Страны (коды через запятую, пусто = любые):")
        self.vars["rotation.countries_str"].set(", ".join(self.st.get("rotation.countries", [])))
        self._check(f, "rotation.require_https", "Только с поддержкой HTTPS")
        self._check(f, "rotation.only_favorites", "Только избранное")
        self._check(f, "rotation.avoid_repeat", "Не повторять недавно использованные")
        for scheme in ("http", "https", "socks4", "socks5"):
            var = tk.BooleanVar(value=scheme in (self.st.get("rotation.schemes") or []))
            self.vars[f"rotation.scheme.{scheme}"] = var
            ctk.CTkCheckBox(f, text=f"Разрешить {scheme.upper()}", variable=var, font=self.f_small,
                            text_color=self.pal["fg"], fg_color=self.pal["accent"]).pack(anchor="w", pady=2)
        self._slider(f, "rotation.health_check_sec", "Проверять активный прокси каждые", 5, 120, 23, " с")
        self._option(f, "rotation.fail_threshold", "Сбоев подряд до смены:", ["1", "2", "3", "5"])

    def _tab_windows(self, tab) -> None:
        f = self._scroll(tab)
        ctk.CTkLabel(f, text="Локальные шлюзы и подключение браузеров",
                     font=self.f_bold, text_color=self.pal["fg"]).pack(anchor="w", pady=(8, 4))
        ctk.CTkLabel(
            f, text="HTTP-шлюз для браузеров: 127.0.0.1:17890.\n"
                    "SOCKS5-шлюз для совместимых приложений: 127.0.0.1:17891.\n\n"
                    "Оба шлюза используют выбранный в ProxySwitcherNG внешний прокси. "
                    "При активации WinINET текущего пользователя направляется на локальный шлюз; "
                    "внешний адрес прокси напрямую в Windows не записывается. "
                    "DNS и маршруты не меняются.",
            font=self.f_small, text_color=self.pal["dim"], justify="left", wraplength=740,
        ).pack(anchor="w", pady=(0, 12))
        self._check(
            f, "windows.manage_browser_proxy", "Подключать Chrome и Edge через Browser Bridge",
            "Требуется отдельно загрузить расширение из папки browser_bridge через страницу "
            "расширений браузера. Установите Browser Bridge ПОСЛЕДНИМ после RuDostup и ЮБуст: "
            "Chrome отдаёт управление прокси расширению, установленному позже. Сами расширения "
            "не изменяются. При снятии галочки Browser Bridge освобождает управление, и "
            "предыдущие расширения снова получают возможность управлять прокси. "
            "Firefox пока не поддерживается этим мостом."
        )
        ctk.CTkLabel(
            f, text="Папка расширения: browser_bridge рядом с ProxySwitcherNG. "
                    "Chrome: chrome://extensions · Edge: edge://extensions. "
                    "Включите «Режим разработчика» → «Загрузить распакованное расширение».",
            font=self.f_small, text_color=self.pal["dim"], justify="left", wraplength=740,
        ).pack(anchor="w", pady=(0, 10))
        self._check(f, "windows.minimize_to_tray", "Сворачивать в трей вместо закрытия")
        self._check(f, "windows.start_minimized", "Запускать свёрнутым в трей")
        self._check(f, "windows.start_with_windows", "Автозапуск вместе с Windows")

    def _tab_view(self, tab) -> None:
        f = self._scroll(tab)
        self._option(f, "ui.theme", "Тема:", ["dark", "light"])
        self._slider(f, "ui.font_size", "Размер шрифта", 11, 17, 6)
        ctk.CTkLabel(f, text="Тема и размер шрифта применяются после перезапуска приложения.",
                     font=self.f_small, text_color=self.pal["grey"]).pack(anchor="w")
        self._check(f, "ui.hide_dead", "Скрывать нерабочие прокси в таблице")
        self._check(f, "ui.confirm_delete", "Спрашивать подтверждение при удалении")
        self._check(f, "ui.auto_scroll_log", "Автопрокрутка журнала")
        ctk.CTkLabel(f, text=f"Папка данных: {data_dir()}", font=self.f_small,
                     text_color=self.pal["grey"], wraplength=740, justify="left").pack(anchor="w", pady=(14, 0))

    # ---- сохранение ----
    def _save(self) -> None:
        for key, var in self.vars.items():
            if key.startswith("rotation.scheme."):
                continue
            if key == "rotation.countries_str":
                continue
            value = var.get()
            if key in ("checker.retries", "rotation.fail_threshold"):
                value = int(value)
            self.st.set(key, value)
        schemes = [s for s in ("http", "https", "socks4", "socks5")
                   if self.vars.get(f"rotation.scheme.{s}") and self.vars[f"rotation.scheme.{s}"].get()]
        self.st.set("rotation.schemes", schemes or ["http"])
        countries = [c.strip().upper() for c in self.vars["rotation.countries_str"].get().split(",") if c.strip()]
        self.st.set("rotation.countries", countries)
        judges = [l.strip() for l in self.judges.get("1.0", "end").splitlines() if l.strip().startswith("http")]
        if judges:
            self.st.set("targets.judges", judges)
        for s in self.core.sources:
            if s.id in self.src_vars:
                s.enabled = bool(self.src_vars[s.id].get())
        save_sources(self.core.settings, self.core.sources)
        self.st.save()
        self.core.configure_auto_refresh()
        browser_proxy_enabled = bool(self.st.get("windows.manage_browser_proxy", False))
        try:
            browser_proxy_ok = self.core.configure_browser_proxy(browser_proxy_enabled)
        except Exception as exc:
            browser_proxy_ok = False
            browser_proxy_message = str(exc)
        else:
            browser_proxy_message = "Не удалось запустить локальный API Browser Bridge."
        if browser_proxy_enabled and not browser_proxy_ok:
            # Keep all unrelated settings saved; only roll back this optional feature.
            self.st.set("windows.manage_browser_proxy", False)
            self.st.save()
            messagebox.showwarning(
                APP_TITLE,
                "Остальные параметры сохранены. Управление браузерами не включено.\n\n"
                + browser_proxy_message,
                parent=self,
            )
        elif not browser_proxy_enabled and not browser_proxy_ok:
            messagebox.showwarning(
                APP_TITLE,
                "Не удалось восстановить ранее сохранённые политики браузеров. "
                "Не закрывайте приложение до устранения ошибки.\n\n"
                + browser_proxy_message,
                parent=self,
            )

        if "windows.start_with_windows" in self.vars:
            from ..winproxy import set_start_with_windows
            ok, msg = set_start_with_windows(bool(self.vars["windows.start_with_windows"].get()))
            if not ok and theme_is_windows():
                messagebox.showwarning(APP_TITLE, msg, parent=self)
        self.on_saved()
        self.close()


def theme_is_windows() -> bool:
    import sys
    return sys.platform == "win32"


class SourceEditDialog(BaseDialog):
    def __init__(self, master, pal, font, src: Optional[Source], on_done: Callable[[], None]):
        super().__init__(master, pal, font, "Источник прокси", "620x330")
        self.src = src
        self.on_done = on_done
        self.core = master.core
        self.header("Свой источник прокси",
                    "Ссылка должна отдавать текст со строками ip:port (или JSON GeoNode).")
        box = ctk.CTkFrame(self, fg_color="transparent")
        box.pack(fill="both", expand=True, padx=16)
        self.name = tk.StringVar(value=src.name if src else "")
        self.url = tk.StringVar(value=src.url if src else "")
        self.kind = tk.StringVar(value=src.kind if src else "http")
        for label, var in (("Название:", self.name), ("Ссылка:", self.url)):
            ctk.CTkLabel(box, text=label, font=self.f_small, text_color=pal["dim"]).pack(anchor="w", pady=(8, 2))
            ctk.CTkEntry(box, textvariable=var, font=self.f_small, fg_color=pal["panel"],
                         border_color=pal["border"], text_color=pal["fg"]).pack(fill="x")
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", pady=10)
        ctk.CTkLabel(row, text="Тип списка:", font=self.f_small, text_color=pal["dim"]).pack(side="left")
        ctk.CTkOptionMenu(row, values=["http", "https", "socks4", "socks5", "mixed", "geonode"],
                          variable=self.kind, font=self.f_small, width=120,
                          fg_color=pal["panel2"], button_color=pal["border"]).pack(side="left", padx=8)
        self.btn(row, "Определить по ссылке", self._guess, "ghost", 180).pack(side="left", padx=8)
        bar = self.bottom()
        self.btn(bar, "Отмена", self.close, "ghost", 100).pack(side="right")
        self.btn(bar, "Сохранить", self._save, "primary", 130).pack(side="right", padx=8)

    def _guess(self) -> None:
        self.kind.set(guess_kind(self.url.get()))

    def _save(self) -> None:
        url = self.url.get().strip()
        if not url.startswith("http"):
            messagebox.showwarning(APP_TITLE, "Нужна ссылка http(s)://…", parent=self)
            return
        name = self.name.get().strip() or url.split("/")[2][:40]
        if self.src:
            self.src.name, self.src.url, self.src.kind = name, url, self.kind.get()
        else:
            self.core.sources.append(Source(id=f"user_{int(time.time())}", name=name, url=url,
                                            kind=self.kind.get(), enabled=True, builtin=False))
        self.on_done()
        self.close()


class AboutDialog(BaseDialog):
    def __init__(self, master, pal, font):
        super().__init__(master, pal, font, "О программе", "680x520")
        self.header(f"{APP_TITLE} {APP_VERSION}",
                    "Бесплатный аналог Proxy Switcher: поиск бесплатных прокси, проверка и переключение.")
        text = ctk.CTkTextbox(self, font=self.f_small, fg_color=pal["panel"], text_color=pal["fg"],
                              wrap="word", border_width=1, border_color=pal["border"])
        text.pack(fill="both", expand=True, padx=16, pady=6)
        text.insert("1.0", ABOUT_TEXT)
        text.configure(state="disabled")
        bar = self.bottom()
        self.btn(bar, "Закрыть", self.close, "primary", 120).pack(side="right")


ABOUT_TEXT = """КАК ПОЛЬЗОВАТЬСЯ

1. «Найти прокси» — приложение скачает бесплатные списки из включённых источников.
2. «Проверить все» — быстрый тест отсеет мёртвые серверы, у рабочих измерится задержка,
   определится тип (HTTP/HTTPS/SOCKS4/SOCKS5), анонимность, поддержка HTTPS и страна.
3. Двойной клик по строке (или кнопка «Включить прокси») — сервер становится системным
   прокси Windows. Кнопка «Выключить прокси» возвращает исходные настройки.
4. «Автопереключение» — программа сама меняет сервер каждые N секунд и следит,
   чтобы активный прокси оставался живым.

УРОВНИ АНОНИМНОСТИ
  Элитный     — сайт не видит ни ваш IP, ни факт использования прокси.
  Анонимный   — ваш IP скрыт, но видно, что запрос идёт через прокси.
  Прозрачный  — ваш настоящий IP передаётся в заголовках. Для анонимности не годится.

ГОРЯЧИЕ КЛАВИШИ
  Ctrl+G — найти прокси       F5 — проверить всё
  Ctrl+N — добавить вручную   Ctrl+F — поиск
  Delete — удалить            Ctrl+S — экспорт

ВАЖНО
Бесплатные публичные прокси — чужие компьютеры. Не передавайте через них пароли,
банковские данные и личную переписку: трафик может логироваться и подменяться.
Для чувствительных задач используйте собственные или доверенные серверы.
"""
