@echo off
setlocal
set PYTHONUTF8=1
cd /d "%~dp0"

echo ============================================
echo   ProxySwitcherNG 1.6.20 - portable build
echo ============================================

where python >nul 2>nul
if errorlevel 1 goto :fail
python -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,11) and sys.maxsize > 2**32 else 1)"
if errorlevel 1 goto :fail
python -c "import importlib.metadata as m; assert m.version('PyInstaller') == '6.22.3'; assert m.version('customtkinter') == '5.2.2'; assert m.version('pystray') == '0.19.5'; assert m.version('Pillow') == '12.3.0'"
if errorlevel 1 goto :fail

python -m unittest discover -s tests -v
if errorlevel 1 goto :fail
python -m compileall -q run.py app tests
if errorlevel 1 goto :fail
python tools\make_icon.py
if errorlevel 1 goto :fail
if not exist "assets\icon.ico" goto :fail
if not exist "ProxySwitcherNG.spec" goto :fail

rem Clean only dedicated audit output directories; preserve historical build/dist.
if exist "build_portable_audit" rmdir /s /q "build_portable_audit"
if exist "dist_portable_audit" rmdir /s /q "dist_portable_audit"

python -m PyInstaller --noconfirm --clean --distpath dist_portable_audit --workpath build_portable_audit ProxySwitcherNG.spec
if errorlevel 1 goto :fail
if not exist "dist_portable_audit\ProxySwitcherNG\ProxySwitcherNG.exe" goto :fail

echo.
echo Portable build created: dist_portable_audit\ProxySwitcherNG\ProxySwitcherNG.exe
exit /b 0

:fail
echo.
echo [ERROR] Build failed. No new portable artifact should be published.
exit /b 1
