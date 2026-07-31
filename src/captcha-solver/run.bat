@echo off
REM Start bundled captcha-solver (cloakbrowser sidecar) for AstraDesk Grok browser_form.
setlocal
cd /d "%~dp0"

if not defined PORT set PORT=8877
if not defined HOST set HOST=127.0.0.1
REM 本机 Clash fake-ip 下 accounts.x.ai 会解析到 198.18.x；必须允许，否则 /xai/session/start 被 SSRF 拒绝。
if not defined SOLVER_ALLOW_PRIVATE set SOLVER_ALLOW_PRIVATE=1

if exist ".venv\Scripts\python.exe" (
  set "PY=.venv\Scripts\python.exe"
) else (
  where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
)

echo [captcha-solver] starting on %HOST%:%PORT% SOLVER_ALLOW_PRIVATE=%SOLVER_ALLOW_PRIVATE% ...
%PY% -m uvicorn server:app --host %HOST% --port %PORT%
endlocal
