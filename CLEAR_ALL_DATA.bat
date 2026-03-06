@echo off
title CLEAR ALL DATABASE DATA
color 0C

echo.
echo ================================================
echo   CLEAR ALL DATABASE DATA
echo ================================================
echo.
echo WARNING: This will delete ALL data and recreate the database!
echo.
pause

cd /d "%~dp0"

echo.
echo [1] Stopping any running Python processes...
taskkill /F /IM python.exe /T >nul 2>&1

echo [2] Waiting for processes to close...
ping 127.0.0.1 -n 3 >nul

echo [3] Deleting database files...
del /F /Q siem.db 2>nul
del /F /Q siem.db-shm 2>nul
del /F /Q siem.db-wal 2>nul
rmdir /S /Q instance 2>nul

echo [4] Deleting agent control files...
rmdir /S /Q agent_control 2>nul

echo [5] Creating fresh database...
echo.

call venv\Scripts\activate.bat
echo y | python init_database.py

echo.
echo ================================================
echo   DATABASE RESET COMPLETE
echo ================================================
echo.
echo IMPORTANT - CLEAR YOUR BROWSER:
echo.
echo   1. Close the dashboard if running
echo   2. Close your browser COMPLETELY
echo   3. Open browser in Incognito/Private mode
echo   4. Go to http://localhost:5000
echo   5. Login with admin:admin123
echo.
echo The dashboard should show 0 for everything.
echo.
pause
