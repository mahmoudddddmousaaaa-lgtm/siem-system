@echo off
title Check Database Status
color 0B

cd /d "%~dp0"

echo.
echo ================================================
echo   DATABASE STATUS CHECK
echo ================================================
echo.

REM Check if database exists
if not exist siem.db (
    echo [!] Database file does not exist!
    echo [!] Run INIT_DATABASE.bat or start the dashboard to create it.
    echo.
    pause
    exit /b 1
)

echo [*] Database file found: siem.db
echo [*] Size:
dir siem.db | find "siem.db"
echo.

echo [*] Database record counts:
echo.

call venv\Scripts\activate.bat

python -c "import sqlite3; conn = sqlite3.connect('siem.db'); c = conn.cursor(); print('[Network Logs]'); c.execute('SELECT COUNT(*) FROM network_logs'); print('  Count:', c.fetchone()[0]); print('[Windows Logs]'); c.execute('SELECT COUNT(*) FROM windows_logs'); print('  Count:', c.fetchone()[0]); print('[Alerts]'); c.execute('SELECT COUNT(*) FROM alerts'); print('  Count:', c.fetchone()[0]); print('[Threat Intelligence]'); c.execute('SELECT COUNT(*) FROM threat_intelligence'); print('  Count:', c.fetchone()[0]); conn.close()"

echo.
echo ================================================
echo.
echo If counts are 0 but browser shows numbers,
echo it is BROWSER CACHE!
echo.
echo Solution:
echo   1. Close browser completely
echo   2. Open in Incognito mode
echo   3. Go to http://localhost:5000
echo.
pause
