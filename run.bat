@echo off
rem Run NetTray without console window (Python 3.10+ required)
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw nettray.py
) else (
    start "" /min py -3 nettray.py
)