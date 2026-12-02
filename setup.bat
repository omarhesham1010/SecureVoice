@echo off
REM Run this ONCE on each laptop (Sender, Receiver, and the MITM/guest
REM laptop). It creates a private Python virtual environment in .venv and
REM installs exactly the 3 packages this project needs, so nothing else on
REM the laptop is touched.
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>nul
    if not errorlevel 1 goto install_dependencies
)

set SV_PYTHON=python
for %%V in (3.10 3.11 3.12) do (
    py -%%V -c "import sys" >nul 2>nul
    if not errorlevel 1 set SV_PYTHON=py -%%V
)
for %%V in (310 311 312) do (
    if exist "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" (
        set SV_PYTHON="%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
    )
)
%SV_PYTHON% -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>nul
if errorlevel 1 (
    echo Python 3.10 or newer is required. Install Python 3.12 from
    echo https://www.python.org/downloads/ and check "Add python.exe to PATH",
    echo then run this script again.
    pause
    exit /b 1
)

echo Creating virtual environment in .venv ...
%SV_PYTHON% -m venv --upgrade .venv
if errorlevel 1 goto failed

:install_dependencies
echo Installing dependencies (pycryptodome, sounddevice, numpy) ...
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto failed
.venv\Scripts\python.exe -c "import Crypto.Cipher.AES, numpy, sounddevice" >nul 2>nul
if errorlevel 1 (
    echo Reinstalling dependencies for the selected Python version ...
    .venv\Scripts\python.exe -m pip install --force-reinstall -r requirements.txt
    if errorlevel 1 goto failed
)
.venv\Scripts\python.exe -c "import Crypto.Cipher.AES, numpy, sounddevice"
if errorlevel 1 goto failed
.venv\Scripts\python.exe -c "import tkinter; tkinter.Tcl()"
if errorlevel 1 (
    echo Tkinter could not initialize. Repair Python and enable Tcl/Tk support.
    goto failed
)

echo.
echo Done. To run, double-click one of:
echo   run_sender.bat      (on the Sender laptop)
echo   run_receiver.bat    (on the Receiver laptop)
echo   run_mitm.bat        (on the guest / MITM laptop)
pause
exit /b 0

:failed
echo Setup failed. Check the error above and run setup.bat again.
pause
exit /b 1
