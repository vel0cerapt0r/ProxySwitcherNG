@echo off
chcp 65001 >nul
title Proxy Switcher NG
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
    echo [ОШИБКА] Не найден Python 3.10+ . Установите с https://www.python.org/downloads/
    echo При установке отметьте "Add python.exe to PATH".
    pause
    exit /b 1
)

py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)"
if errorlevel 1 (
    echo [ОШИБКА] Требуется Python 3.10 или новее.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Первый запуск: создаю окружение и ставлю зависимости...
    py -3 -m venv .venv
    if errorlevel 1 goto :venv_error
)
call ".venv\Scripts\activate.bat"
if errorlevel 1 goto :venv_error

if not exist ".venv\Scripts\pythonw.exe" (
    echo [ОШИБКА] В виртуальном окружении не найден pythonw.exe.
    pause
    exit /b 1
)

python -c "import customtkinter" >nul 2>nul
if errorlevel 1 (
    echo Устанавливаю зависимости приложения...
    python -m pip install --upgrade pip
    if errorlevel 1 goto :install_error
    python -m pip install -r requirements.txt
    if errorlevel 1 goto :install_error
)

start "" "%CD%\.venv\Scripts\pythonw.exe" run.py %*
exit /b 0

:venv_error
echo [ОШИБКА] Не удалось создать или активировать виртуальное окружение.
pause
exit /b 1

:install_error
echo [ОШИБКА] Не удалось установить зависимости. Проверьте подключение к интернету.
pause
exit /b 1
