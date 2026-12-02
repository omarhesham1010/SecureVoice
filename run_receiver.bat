@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo SecureVoice setup is missing. Run setup.bat in this folder first.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" run_receiver.py
set "SV_EXIT=%errorlevel%"
if not "%SV_EXIT%"=="0" echo SecureVoice could not start. Run setup.bat and check the last error above.
pause
exit /b %SV_EXIT%
