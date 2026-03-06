@echo off
REM ========================================
REM Start All SIEM Components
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

title SIEM System - Master Startup
color 0D

echo.
echo ================================================
echo   SIEM System - Master Startup Script
echo ================================================
echo.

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

    REM Install dependencies
    echo [*] Installing dependencies...
    call venv\Scripts\activate.bat
    pip install -r requirements.txt
    call venv\Scripts\deactivate.bat
)

echo.
echo [*] Starting SIEM System components...
echo.
echo This will open 4 windows:
echo   1. Dashboard (Flask web server)
echo   2. Network Agent (packet capture)
echo   3. Windows Agent (event logs)
echo   4. Threat Intelligence Agent
echo.
echo All components will use the virtual environment
echo Make sure Npcap is installed for network capture!
echo.

pause

echo [*] Starting Dashboard...
start "SIEM Dashboard" cmd /k "cd /d "%~dp0" && START_DASHBOARD.bat"

timeout /t 5 /nobreak >nul

echo [*] Starting Network Agent...
start "Network Agent" cmd /k "cd /d "%~dp0" && START_NETWORK_AGENT.bat"

timeout /t 2 /nobreak >nul

echo [*] Starting Windows Agent...
start "Windows Agent" cmd /k "cd /d "%~dp0" && START_WINDOWS_AGENT.bat"

timeout /t 2 /nobreak >nul

echo [*] Starting Threat Intelligence Agent...
start "Threat Intel Agent" cmd /k "cd /d "%~dp0" && START_THREAT_INTEL_AGENT.bat"

echo.
echo ================================================
echo   All components started!
echo ================================================
echo.
echo Dashboard: http://localhost:5000
echo Login: admin / admin123
echo.
echo To stop: Close all opened windows
echo.

pause
