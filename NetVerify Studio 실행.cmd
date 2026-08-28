@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"

if not exist ".runtime-venv\Scripts\python.exe" (
    echo [NetVerify Studio] Python 3.12 runtime was not found.
    echo Please reinstall the NetVerify Studio runtime.
    pause
    exit /b 1
)

start "NetVerify Studio" /b "%~dp0.runtime-venv\Scripts\pythonw.exe" -m netverify.ui
