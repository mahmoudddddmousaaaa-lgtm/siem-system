@echo off
REM ========================================
REM SIEM Database Initialization
REM ========================================

title SIEM Database Initialization
color 0E

cd /d "%~dp0"

echo.
echo ================================================
echo   SIEM System - Database Initialization
echo ================================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH
    pause
    exit /b 1
)

echo [*] Python detected
echo.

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

echo [*] Running database initialization...
echo.

REM Run initialization script
python init_database.py

REM Deactivate when done
call venv\Scripts\deactivate.bat

echo.
pause
