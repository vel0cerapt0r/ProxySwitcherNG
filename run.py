"""Proxy Switcher NG — точка входа (GUI и консольный режим)."""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ProxySwitcherNG",
        description="Поиск бесплатных прокси, проверка и переключение системного прокси Windows.")
    p.add_argument("--cli", action="store_true", help="консольный режим без окна")
    p.add_argument("--fetch", action="store_true", help="скачать списки прокси")
    p.add_argument("--check", action="store_true", help="проверить прокси")
    p.add_argument("--limit", type=int, default=0, help="ограничить число проверяемых прокси")
    p.add_argument("--workers", type=int, default=0, help="потоков проверки")
    p.add_argument("--timeout", type=int, default=0, help="таймаут, мс")
    p.add_argument("--alive-only", action="store_true", help="проверять только ранее живые")
    p.add_argument("--export", metavar="ФАЙЛ", help="выгрузить рабочие прокси в файл")
    p.add_argument("--format", default="txt", choices=["txt", "url", "csv", "json"], help="формат выгрузки")
    p.add_argument("--minimized", action="store_true", help="запустить свёрнутым в трей")
    p.add_argument("--reset", action="store_true", help="очистить базу прокси перед началом")
    return p


def run_cli(args) -> int:
    from app.core import Core
    from app.models import ALIVE

    core = Core()
    if args.workers:
        core.settings.set("checker.workers", args.workers)
    if args.timeout:
        core.settings.set("checker.timeout_ms", args.timeout)
    if args.reset:
        core.store.clear()

    def drain(prefix=""):
        while True:
            try:
                ev = core.events.get_nowait()
            except Exception:
                break
            if ev.kind in ("source_done", "fetch_done", "check_done", "log", "error", "myip"):
                d = ev.data
                if ev.kind == "source_done":
                    src = d.get("source")
                    print(f"  {src.name}: {d.get('found', 0)} шт. "
                          f"{'(' + d['error'] + ')' if d.get('error') else ''}")
                elif ev.kind == "myip":
                    print(f"  Мой IP: {d.get('ip') or 'не определён'}")
                else:
                    print(f"{prefix}{d.get('message', ev.kind)} {d if ev.kind == 'error' else ''}")

    if args.fetch or not len(core.store):
        print("Загрузка списков прокси…")
        core.fetch_sources()
        while core.fetching:
            time.sleep(0.3)
            drain()
        drain()
        print(f"В базе: {len(core.store)} прокси")

    if args.check:
        proxies = core.store.all()
        if args.alive_only:
            proxies = [p for p in proxies if p.status == ALIVE]
        if args.limit:
            proxies = proxies[: args.limit]
        print(f"Проверка {len(proxies)} прокси в {core.settings.get('checker.workers')} потоков…")
        t0 = time.time()
        core.check(proxies)
        last = 0
        while core.checking:
            time.sleep(0.5)
            job = core.check_job
            if job and job.done - last >= 200:
                last = job.done
                print(f"  {job.done}/{job.total} · живых {job.alive} · {job.done / max(0.1, time.time() - t0):.0f} прокси/с")
            while True:
                try:
                    core.events.get_nowait()
                except Exception:
                    break
        drain()
        alive = core.store.alive()
        print(f"Готово за {time.time() - t0:.1f} с. Рабочих: {len(alive)}")
        alive.sort(key=lambda p: p.quality(), reverse=True)
        for p in alive[:15]:
            print(f"  {p.address:24} {p.scheme_ru:7} {str(p.latency_ms) + ' мс':>9}  "
                  f"{p.country or '--':2}  {p.anonymity:11} {'HTTPS' if p.https_ok else ''}")

    if args.export:
        alive = core.store.alive()
        alive.sort(key=lambda p: p.quality(), reverse=True)
        text = core.store.export(alive, args.format)
        Path(args.export).write_text(text, encoding="utf-8")
        print(f"Выгружено {len(alive)} рабочих прокси → {args.export}")

    if not core.shutdown():
        print(
            "Не удалось безопасно восстановить системный прокси Windows: "
            + (getattr(core, "last_shutdown_error", "") or "причина не подтверждена"),
            file=sys.stderr,
        )
        return 1
    return 0


def run_gui(args) -> int:
    # GUI работает с пониженным приоритетом, чтобы оставлять ресурсы Windows другим задачам.
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.SetPriorityClass.argtypes = (wintypes.HANDLE, wintypes.DWORD)
            kernel32.SetPriorityClass.restype = wintypes.BOOL
            kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x00004000)  # BELOW_NORMAL_PRIORITY_CLASS
        except Exception:
            pass
    try:
        import customtkinter  # noqa: F401
    except ImportError:
        msg = ("Не установлена библиотека customtkinter.\n\n"
               "Откройте командную строку в папке программы и выполните:\n"
               "    pip install -r requirements.txt\n\n"
               "Или запустите run.bat — он сделает это автоматически.")
        try:
            import tkinter
            from tkinter import messagebox
            root = tkinter.Tk()
            root.withdraw()
            messagebox.showerror("Proxy Switcher NG", msg)
            root.destroy()
        except Exception:
            print(msg)
        return 1

    from app.core import Core
    from app.ui.main import MainWindow

    core = Core()
    if args.reset:
        core.store.clear()
    win = MainWindow(core, start_minimized=args.minimized or
                     bool(core.settings.get("windows.start_minimized", False)))
    win.mainloop()
    return 0


def main() -> int:
    args = build_parser().parse_args()
    if args.cli:
        return run_cli(args)
    return run_gui(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nПрервано пользователем")
        sys.exit(130)
