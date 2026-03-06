@echo off
REM ========================================
REM SIEM Dashboard Startup Script
REM ========================================

title SIEM Dashboard
color 0A

echo.
echo ================================================
echo   SIEM System - Starting Dashboard
echo ================================================
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH
    echo Please install Python 3.8 or higher
    pause
    exit /b 1
)

echo [*] Python detected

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

REM Install/upgrade dependencies if requirements.txt exists
if exist "requirements.txt" (
    echo [*] Checking dependencies...
    pip install -q -r requirements.txt
    if errorlevel 1 (
        echo [WARNING] Some dependencies may not have installed correctly
    )
)

echo [*] Starting Flask dashboard...
echo.
echo Dashboard will be available at: http://localhost:5000
echo Default login: admin / admin123
echo.
echo Press Ctrl+C to stop the dashboard
echo ================================================
echo.

REM Start the dashboard
python app.py

REM Deactivate virtual environment when done
call venv\Scripts\deactivate.bat

pause
