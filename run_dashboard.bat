@echo off
title Honeypot Attacker Fingerprinting Dashboard
echo ========================================================
echo Starting Honeypot Operations Dashboard (Streamlit)...
echo ========================================================

cd /d "%~dp0"

set PYTHON_PATH="C:\Users\hp\AppData\Local\Programs\Python\Python313\python.exe"

if exist %PYTHON_PATH% (
    %PYTHON_PATH% -m streamlit run dashboard/app.py
) else (
    python -m streamlit run dashboard/app.py
)
pause
