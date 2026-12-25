@echo off
rem Password Vault launcher - double-click this file.
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
    echo Python launcher "py" not found. Install Python from https://www.python.org/downloads/
    pause
    exit /b 1
)

rem Install missing libraries on first run.
py -c "import customtkinter, cryptography" >nul 2>nul
if errorlevel 1 (
    echo Installing required libraries...
    py -m pip install --user -r requirements.txt
    if errorlevel 1 (
        echo Failed to install libraries.
        pause
        exit /b 1
    )
)

rem Start the app without a console window.
start "" pyw "%~dp0app.py"
