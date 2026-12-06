@echo off
title Replay Honeypot Attack Session
echo ========================================================
echo Replaying Sample Attacker Session through Pipeline...
echo ========================================================

set PYTHON_PATH="C:\Users\hp\AppData\Local\Programs\Python\Python313\python.exe"

if exist %PYTHON_PATH% (
    %PYTHON_PATH% scripts/replay_session.py %*
) else (
    python scripts/replay_session.py %*
)
pause
