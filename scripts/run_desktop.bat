@echo off
rem ============================================================
rem  EVIDENCEOS Native Forensic Desktop GUI Launcher (Windows)
rem ============================================================

set DIR=%~dp0..
cd /d "%DIR%"

set PYTHONPATH=%DIR%;%DIR%\backend;%PYTHONPATH%

if exist "%DIR%\backend\.venv\Scripts\python.exe" (
    "%DIR%\backend\.venv\Scripts\python.exe" "%DIR%\desktop\main.py" %*
) else (
    python "%DIR%\desktop\main.py" %*
)
