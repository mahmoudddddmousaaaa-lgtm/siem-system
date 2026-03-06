@echo off
REM ========================================
REM Threat Intelligence Agent Startup Script
REM ========================================

title Threat Intelligence Agent
color 0B

echo.
echo ================================================
echo   SIEM System - Starting Threat Intel Agent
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

REM Install/upgrade dependencies
if exist "requirements.txt" (
    echo [*] Checking dependencies...
    pip install -q -r requirements.txt
    if errorlevel 1 (
        echo [WARNING] Some dependencies may not have installed correctly
    )
)

echo [*] Starting Threat Intelligence Agent...
echo.
echo This agent checks IP reputation
echo Make sure the dashboard is running first!
echo.
echo Press Ctrl+C to stop the agent
echo ================================================
echo.

REM Change to script directory
cd /d "%~dp0"

REM Start the threat intel agent
python agents\threat_intel_agent.py

REM Deactivate virtual environment when done
call venv\Scripts\deactivate.bat

pause
