@echo off
chcp 65001 >nul
setlocal
title РЎРѕР·РґР°РЅРёРµ СѓСЃС‚Р°РЅРѕРІС‰РёРєР° Proxy Switcher NG 1.6.13
cd /d "%~dp0"

echo ============================================
echo   ProxySwitcherNG 1.6.13 вЂ” Windows Installer
echo ============================================
echo.

echo [1/3] Р’С‹РїРѕР»РЅСЏСЋ С‡РёСЃС‚СѓСЋ СЃР±РѕСЂРєСѓ РїСЂРёР»РѕР¶РµРЅРёСЏ...
call build.bat
if errorlevel 1 goto :fail

echo [2/3] РС‰Сѓ Inno Setup 6 РёР»Рё 7...
set "ISCC="
if exist "%LOCALAPPDATA%\Programs\Inno Setup 7\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 7\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 7\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 7\ISCC.exe"
if exist "%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe"
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do set "ISCC=%%I"
if not defined ISCC (
    echo [РћРЁРР‘РљРђ] Inno Setup 6.7+ РёР»Рё 7 РЅРµ РЅР°Р№РґРµРЅ.
    echo РЈСЃС‚Р°РЅРѕРІРёС‚Рµ Inno Setup: https://jrsoftware.org/inno-setup/downloads
    goto :fail
)

echo [3/3] РљРѕРјРїРёР»РёСЂСѓСЋ СѓСЃС‚Р°РЅРѕРІС‰РёРє...
"%ISCC%" installer.iss
if errorlevel 1 goto :fail
if not exist "installer_output\ProxySwitcherNG-Setup-1.6.13.exe" goto :fail

echo.
echo ============================================
echo   РЈРЎРўРђРќРћР’Р©РРљ РЎРћР—Р”РђРќ:
echo   %CD%\installer_output\ProxySwitcherNG-Setup-1.6.13.exe
echo ============================================
echo.
exit /b 0

:fail
echo.
echo [РћРЁРР‘РљРђ] РЎР±РѕСЂРєР° СѓСЃС‚Р°РЅРѕРІС‰РёРєР° РЅРµ Р·Р°РІРµСЂС€РµРЅР°. РЎРј. СЃРѕРѕР±С‰РµРЅРёСЏ РІС‹С€Рµ.
pause
exit /b 1

