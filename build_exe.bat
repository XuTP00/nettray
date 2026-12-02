@echo off
rem ============================================================================
rem  NetTray build script. ASCII-only on purpose: cmd.exe misparses UTF-8
rem  Cyrillic after chcp 65001, so keep .bat files free of non-ASCII chars.
rem  Output: NetTray\NetTray.exe + NetTray\_internal\
rem ============================================================================
cd /d "%~dp0"

set "PY=py -3"
%PY% --version >nul 2>nul
if errorlevel 1 set "PY=python"

echo [1/4] Installing dependencies...
%PY% -m pip install --upgrade pystray Pillow "pyinstaller>=6.0"
if errorlevel 1 (
    echo ERROR: pip failed. Python 3.10+ required.
    pause
    exit /b 1
)

echo [2/4] Preparing icon...
if not exist icon.ico (
    %PY% nettray.py --make-icon
    if errorlevel 1 echo WARNING: icon.ico not created, building without icon.
)

set "ICON_OPT="
if exist icon.ico set "ICON_OPT=--icon icon.ico"

echo [3/4] Building exe...
%PY% -m PyInstaller --noconfirm --clean --onedir --noconsole --name NetTray %ICON_OPT% --distpath "%~dp0." --workpath "%~dp0_build" --specpath "%~dp0_build" nettray.py
if errorlevel 1 (
    echo ERROR: PyInstaller failed, see messages above.
    pause
    exit /b 1
)

echo [4/4] Cleaning temp files...
if exist "%~dp0_build" rmdir /s /q "%~dp0_build"
if exist "%~dp0build" rmdir /s /q "%~dp0build"
if exist "%~dp0dist" rmdir /s /q "%~dp0dist"
if exist "%~dp0NetTray.spec" del /q "%~dp0NetTray.spec"

echo.
if exist "%~dp0NetTray\NetTray.exe" (
    echo DONE: NetTray\NetTray.exe + NetTray\_internal\
    echo Copy the whole NetTray folder anywhere and run NetTray.exe.
) else (
    echo ERROR: NetTray\NetTray.exe not found.
)
pause