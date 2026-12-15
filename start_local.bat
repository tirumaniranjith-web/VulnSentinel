@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    call "%~dp0setup.bat"
)
".venv\Scripts\python.exe" run.py
