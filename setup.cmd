@echo off
setlocal
cd /d "%~dp0"
py -3.12 -m venv .venv || exit /b 1
.venv\Scripts\python.exe -m pip install -r requirements.txt || exit /b 1
.venv\Scripts\python.exe -m unittest -v || exit /b 1
.venv\Scripts\python.exe audit.py setup
