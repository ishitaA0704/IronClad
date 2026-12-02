@echo off
cd /d "%~dp0"
title IronClad 1-Click Hardware Security Launcher

if exist ".venv\Scripts\python.exe" goto use_venv
where python >nul 2>&1
if not errorlevel 1 goto use_python
where py >nul 2>&1
if not errorlevel 1 goto use_py

echo [Error] Python 3.10+ not found. Please install Python from python.org.
pause
exit /b 1

:use_venv
".venv\Scripts\python.exe" launch_ironclad.py
goto done

:use_python
python launch_ironclad.py
goto done

:use_py
py -3 launch_ironclad.py

:done
if errorlevel 1 pause
