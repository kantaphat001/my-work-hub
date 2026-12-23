@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo   SecureAuth Guard - Server Launcher
echo ============================================================
echo.

set "VENV_PY=.venv\Scripts\python.exe"
set "UV_EXE=uv"

if not exist "%VENV_PY%" (
    echo [INFO] .venv not found. Setting up environment for this PC...
    goto :need_setup
)

"%VENV_PY%" -c "import fastapi, uvicorn, jinja2, multipart, argon2, pyotp, qrcode, PIL, cryptography" >nul 2>&1
if not errorlevel 1 goto :start_server
echo [INFO] Existing .venv is incomplete or from another PC. Rebuilding .venv...

:need_setup
where uv >nul 2>&1
if not errorlevel 1 goto :setup_with_uv
if exist "%USERPROFILE%\.local\bin\uv.exe" (
    set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
    goto :setup_with_uv
)
if exist "%LOCALAPPDATA%\uv\uv.exe" (
    set "UV_EXE=%LOCALAPPDATA%\uv\uv.exe"
    goto :setup_with_uv
)

python -c "import sys, venv, ensurepip" >nul 2>&1
if not errorlevel 1 (
    set "SYS_PY=python"
    goto :setup_with_python
)

py -3 -c "import sys, venv, ensurepip" >nul 2>&1
if not errorlevel 1 (
    set "SYS_PY=py -3"
    goto :setup_with_python
)

echo [INFO] Python was not found on this PC.
echo [INFO] Downloading uv and Python automatically (no admin required)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex"
if errorlevel 1 goto :no_python_error

if exist "%USERPROFILE%\.local\bin\uv.exe" (
    set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
    goto :setup_with_uv
)
if exist "%LOCALAPPDATA%\uv\uv.exe" (
    set "UV_EXE=%LOCALAPPDATA%\uv\uv.exe"
    goto :setup_with_uv
)
where uv >nul 2>&1
if not errorlevel 1 goto :setup_with_uv
goto :no_python_error

:setup_with_uv
echo [INFO] Creating .venv and installing dependencies with uv...
if exist ".venv" rmdir /s /q ".venv"
"%UV_EXE%" venv .venv
if errorlevel 1 goto :setup_failed
"%UV_EXE%" pip install -r requirements.txt --python "%VENV_PY%"
if errorlevel 1 goto :setup_failed
goto :verify_and_start

:setup_with_python
echo [INFO] Creating .venv and installing dependencies with %SYS_PY%...
if exist ".venv" rmdir /s /q ".venv"
%SYS_PY% -m venv .venv
if errorlevel 1 goto :setup_failed
"%VENV_PY%" -m pip install --upgrade pip
"%VENV_PY%" -m pip install -r requirements.txt
if errorlevel 1 goto :setup_failed
goto :verify_and_start

:verify_and_start
"%VENV_PY%" -c "import fastapi, uvicorn, jinja2, multipart, argon2, pyotp, qrcode, PIL, cryptography"
if errorlevel 1 goto :setup_failed

:start_server
echo.
echo [OK] Environment is ready.
echo [INFO] Open in browser: http://127.0.0.1:8000
echo [INFO] Press Ctrl+C to stop the server.
echo.
"%VENV_PY%" -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-use-colors
if errorlevel 1 (
    echo.
    echo [ERROR] Server stopped with an error. Check if port 8000 is already in use.
)
goto :end

:no_python_error
echo.
echo [ERROR] Could not find or install Python automatically.
echo Please install Python 3.11+ from https://www.python.org/downloads/
echo Make sure to check "Add python.exe to PATH" during installation.
goto :end

:setup_failed
echo.
echo [ERROR] Failed to set up .venv or install requirements.txt.
echo Check your internet connection and try running run_server.bat again.
goto :end

:end
echo.
pause
