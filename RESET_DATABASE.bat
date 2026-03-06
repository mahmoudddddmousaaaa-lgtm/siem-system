@echo off
title RESET DATABASE
color 0C

echo.
echo ================================================
echo   RESET DATABASE - DELETE ALL DATA
echo ================================================
echo.
echo WARNING: This will permanently delete ALL data!
echo.
pause

cd /d "%~dp0"

echo.
echo [1] Stopping all Python processes...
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

echo.
echo [*] All data deleted!
echo.
echo Next steps:
echo   1. Run INIT_DATABASE.bat to create fresh database
echo   2. Start the dashboard (or use LAUNCHER.bat)
echo   3. Close your browser completely
echo   4. Open browser in Incognito mode
echo   5. Go to http://localhost:5000
echo.
pause
