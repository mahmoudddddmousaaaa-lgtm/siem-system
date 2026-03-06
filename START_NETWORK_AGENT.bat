@echo off
REM ========================================
REM Network Agent Startup Script
REM ========================================

REM Change to script directory first
cd /d "%~dp0"

REM Check for administrator privileges and elevate if needed
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d %~dp0 && %~f0' -Verb RunAs"
    exit /b
)

title Network Agent
color 0C

echo.
echo ================================================
echo   SIEM System - Starting Network Agent
echo ================================================
echo.

echo [*] Running with Administrator privileges
echo [*] Checking Python...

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

echo [*] Starting Network Agent...
echo.
echo This agent captures network packets
echo Make sure the dashboard is running first!
echo Make sure Npcap is installed!
echo.
echo Press Ctrl+C to stop the agent
echo ================================================
echo.

REM Start the network agent
python agents\network_agent.py

REM Deactivate virtual environment when done
call venv\Scripts\deactivate.bat

pause
