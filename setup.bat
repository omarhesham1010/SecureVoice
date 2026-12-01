@echo off
REM Run this ONCE on each laptop (Sender, Receiver, and the MITM/guest
REM laptop). It creates a private Python virtual environment in .venv and
REM installs exactly the 3 packages this project needs, so nothing else on
REM the laptop is touched.
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python was not found on PATH. Install Python 3.11 or 3.12 from
    echo https://www.python.org/downloads/ and check "Add python.exe to PATH",
    echo then run this script again.
    pause
    exit /b 1
)

echo Creating virtual environment in .venv ...
python -m venv .venv

echo Installing dependencies (pycryptodome, sounddevice, numpy) ...
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo.
echo Done. To run, double-click one of:
echo   run_sender.bat      (on the Sender laptop)
echo   run_receiver.bat    (on the Receiver laptop)
echo   run_mitm.bat        (on the guest / MITM laptop)
pause
