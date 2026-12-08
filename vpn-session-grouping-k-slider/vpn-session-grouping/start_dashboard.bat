@echo off
REM Double-click to launch the interactive dashboard (Windows).
cd /d "%~dp0"
set PYTHONUTF8=1
where python >nul 2>nul && (set PY=python) || (set PY=py)
echo Installing / checking requirements...
%PY% -m pip install -q -r requirements.txt
echo Starting server... the dashboard opens at http://localhost:8000
echo Keep this window open while you use the dashboard. Close it to stop.
%PY% server.py
pause
