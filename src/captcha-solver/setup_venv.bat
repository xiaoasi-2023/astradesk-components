@echo off
REM Create local venv and install deps for bundled captcha-solver (Windows).
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %ERRORLEVEL%==0 (
  set "PY=py -3"
) else (
  where python >nul 2>nul
  if %ERRORLEVEL%==0 (set "PY=python") else (
    echo [captcha-solver] Python 3 not found in PATH. Install Python 3.10+ first.
    exit /b 1
  )
)

echo [captcha-solver] creating .venv ...
%PY% -m venv .venv
if errorlevel 1 exit /b 1

echo [captcha-solver] installing requirements (includes cloakbrowser) ...
".venv\Scripts\python.exe" -m pip install -U pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 exit /b 1

echo [captcha-solver] setup done. Run run.bat or let AstraDesk auto-start.
endlocal
