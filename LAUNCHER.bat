@echo off
REM ========================================
REM SIEM System - GUI Launcher
REM ========================================

title SIEM Launcher
color 0B

REM Save the directory where this script is located
cd /d "%~dp0"

echo.
echo ================================================
echo   SIEM System - GUI Launcher
echo ================================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH
    echo Please install Python 3.8 or higher
    pause
    exit /b 1
)

echo [*] Python detected

REM Check and request Administrator privileges
net session >nul 2>&1
if errorlevel 1 (
    echo [WARNING] Not running as Administrator
    echo [*] Requesting Administrator privileges...
    echo.
    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d %~dp0 && %~f0' -Verb RunAs"
    exit /b
)

echo [*] Running with Administrator privileges

REM Check if virtual environment exists
if not exist "venv" (
    echo [*] Virtual environment not found
    echo [*] Creating virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment
        pause
        exit /b 1
    )
    echo [*] Virtual environment created successfully
)

REM Activate virtual environment
echo [*] Activating virtual environment...
call venv\Scripts\activate.bat
if errorlevel 1 (
    echo [ERROR] Failed to activate virtual environment
    pause
    exit /b 1
)

REM Install dependencies if needed
if exist "requirements.txt" (
    echo [*] Checking dependencies...
    pip install -q -r requirements.txt >nul 2>&1
)

REM Start GUI Launcher
echo [*] Starting graphical launcher...
echo.

python LAUNCHER.py

REM Deactivate when done
call venv\Scripts\deactivate.bat

if errorlevel 1 (
    echo.
    echo [ERROR] Failed to start GUI launcher
    echo.
    echo Alternative: Use START_ALL_AGENTS.bat instead
    echo.
)

pause
