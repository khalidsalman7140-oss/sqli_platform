@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe py -3.12 -m venv .venv
if errorlevel 1 goto error
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto error
set OPENBLAS_NUM_THREADS=1
set OMP_NUM_THREADS=1
echo Open http://127.0.0.1:8000 in your browser after startup.
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
goto end
:error
echo Install Python 3.12 and check your internet connection. See START_HERE_AR.html.
pause
:end
