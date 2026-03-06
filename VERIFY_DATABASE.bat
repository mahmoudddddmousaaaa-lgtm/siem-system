@echo off
title Verify Database Status
color 0B

cd /d "%~dp0"

echo.
echo ================================================
echo   DATABASE VERIFICATION
echo ================================================
echo.

if not exist siem.db (
    echo [!] Database file does not exist!
    echo [!] Run INIT_DATABASE.bat to create it.
    echo.
    pause
    exit /b 1
)

echo [*] Database file found: siem.db
echo.

call venv\Scripts\activate.bat

echo [*] Checking database contents...
echo.

python -c "import sqlite3; conn = sqlite3.connect('siem.db'); c = conn.cursor(); c.execute('SELECT COUNT(*) FROM network_logs'); print('  Network Logs:', c.fetchone()[0]); c.execute('SELECT COUNT(*) FROM windows_logs'); print('  Windows Logs:', c.fetchone()[0]); c.execute('SELECT COUNT(*) FROM alerts'); print('  Alerts:', c.fetchone()[0]); c.execute('SELECT COUNT(*) FROM threat_intelligence'); print('  Threat Intel:', c.fetchone()[0]); conn.close()"

echo.
echo ================================================
echo.
echo If all counts are 0, the database is clean!
echo.
echo If the browser shows different numbers:
echo   1. Close browser completely
echo   2. Hard refresh: Ctrl+Shift+R
echo   3. Or use Incognito mode
echo.
pause
