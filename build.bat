@echo off
chcp 65001 >nul
setlocal
set PYTHONUTF8=1
title РЎР±РѕСЂРєР° Proxy Switcher NG
cd /d "%~dp0"

echo ============================================
echo   ProxySwitcherNG 1.6.13 вЂ” СЃР±РѕСЂРєР° Windows EXE
echo ============================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python 3.11 x64 not found in PATH.
    goto :fail
)
python -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,11) else 1)"
if errorlevel 1 (
    echo [ERROR] Build requires Python 3.11 x64. Use the Python selected by the build environment.
    goto :fail
)
if not exist ".venv\Scripts\python.exe" (
    echo [1/7] РЎРѕР·РґР°СЋ РІРёСЂС‚СѓР°Р»СЊРЅРѕРµ РѕРєСЂСѓР¶РµРЅРёРµ...
    python -m venv .venv
    if errorlevel 1 goto :venv_error
)
call ".venv\Scripts\activate.bat"
if errorlevel 1 goto :venv_error
python -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,11) else 1)"
if errorlevel 1 (
    echo [ERROR] The virtual environment is not Python 3.11. Recreate .venv with Python 3.11 before building.
    goto :fail
)

echo [2/7] РЈСЃС‚Р°РЅР°РІР»РёРІР°СЋ Р·Р°РІРёСЃРёРјРѕСЃС‚Рё Рё PyInstaller...
python -m pip install --upgrade pip
if errorlevel 1 goto :install_error
python -m pip install -r requirements.txt "pyinstaller>=6.10,<7"
if errorlevel 1 goto :install_error

echo [3/7] РџСЂРѕРІРµСЂСЏСЋ С‚РµСЃС‚С‹ РїСЂРѕРµРєС‚Р°...
python -m unittest discover -s tests -v
if errorlevel 1 goto :test_error

echo [4/7] РџСЂРѕРІРµСЂСЏСЋ СЃРёРЅС‚Р°РєСЃРёСЃ...
python -m compileall -q run.py app tests
if errorlevel 1 goto :compile_error

echo [5/7] Р“РµРЅРµСЂРёСЂСѓСЋ РёРєРѕРЅРєСѓ...
python tools\make_icon.py
if errorlevel 1 goto :icon_error
if not exist "assets\icon.ico" goto :icon_error

echo [6/7] РЈРґР°Р»СЏСЋ СЃС‚Р°СЂСѓСЋ СЃР±РѕСЂРєСѓ...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist ProxySwitcherNG.spec del /q ProxySwitcherNG.spec

echo [7/7] РЎРѕР±РёСЂР°СЋ EXE (РЅРµСЃРєРѕР»СЊРєРѕ РјРёРЅСѓС‚)...
python -m PyInstaller --noconfirm --clean --onedir --noupx --windowed ^
    --name ProxySwitcherNG ^
    --icon assets\icon.ico ^
    --version-file version_info.txt ^
    --collect-all customtkinter ^
    --collect-all pystray ^
    --collect-all PIL ^
    --hidden-import pystray._win32 ^
    --add-data "assets:assets" ^
    run.py
if errorlevel 1 goto :build_error
if not exist "dist\ProxySwitcherNG\ProxySwitcherNG.exe" goto :build_error

echo.
echo ============================================
echo   РЈРЎРџР•РЁРќРћ: dist\ProxySwitcherNG\ProxySwitcherNG.exe
echo ============================================
echo РќР° С†РµР»РµРІРѕРј РџРљ Python РЅРµ С‚СЂРµР±СѓРµС‚СЃСЏ.
echo РџРµСЂРµРґ СЂР°СЃРїСЂРѕСЃС‚СЂР°РЅРµРЅРёРµРј РїСЂРѕРІРµСЂСЊС‚Рµ Р·Р°РїСѓСЃРє РЅР° С‡РёСЃС‚РѕР№ Windows 10/11.
echo.
exit /b 0

:venv_error
echo [РћРЁРР‘РљРђ] РќРµ СѓРґР°Р»РѕСЃСЊ СЃРѕР·РґР°С‚СЊ РёР»Рё Р°РєС‚РёРІРёСЂРѕРІР°С‚СЊ РІРёСЂС‚СѓР°Р»СЊРЅРѕРµ РѕРєСЂСѓР¶РµРЅРёРµ.
goto :fail
:install_error
echo [РћРЁРР‘РљРђ] РќРµ СѓРґР°Р»РѕСЃСЊ СѓСЃС‚Р°РЅРѕРІРёС‚СЊ Р·Р°РІРёСЃРёРјРѕСЃС‚Рё. РџСЂРѕРІРµСЂСЊС‚Рµ РёРЅС‚РµСЂРЅРµС‚.
goto :fail
:test_error
echo [РћРЁРР‘РљРђ] РўРµСЃС‚С‹ РЅРµ РїСЂРѕР№РґРµРЅС‹. EXE РЅРµ Р±СѓРґРµС‚ СЃРѕР±СЂР°РЅ.
goto :fail
:compile_error
echo [РћРЁРР‘РљРђ] РћС€РёР±РєР° РєРѕРјРїРёР»СЏС†РёРё Python-С„Р°Р№Р»РѕРІ.
goto :fail
:icon_error
echo [РћРЁРР‘РљРђ] РќРµ СѓРґР°Р»РѕСЃСЊ СЃРѕР·РґР°С‚СЊ assets\icon.ico.
goto :fail
:build_error
echo [РћРЁРР‘РљРђ] PyInstaller РЅРµ СЃРјРѕРі СЃРѕР±СЂР°С‚СЊ РїСЂРёР»РѕР¶РµРЅРёРµ.
goto :fail
:fail
echo.
pause
exit /b 1

