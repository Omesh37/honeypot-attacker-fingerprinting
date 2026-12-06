@echo off
title Retrain & Run Fingerprinting Pipeline
echo ========================================================
echo Re-running Full Honeypot Fingerprinting Pipeline...
echo ========================================================

set PYTHON_PATH="C:\Users\hp\AppData\Local\Programs\Python\Python313\python.exe"
if not exist %PYTHON_PATH% set PYTHON_PATH=python

echo [1/5] Generating fresh sample honeypot logs...
%PYTHON_PATH% scripts/generate_sample_logs.py
if %ERRORLEVEL% neq 0 pause && exit /b %ERRORLEVEL%

echo [2/5] Parsing raw logs and binary TTY keystrokes...
%PYTHON_PATH% src/parse_logs.py
if %ERRORLEVEL% neq 0 pause && exit /b %ERRORLEVEL%

echo [3/5] Extracting timing + TTP features and scaling fusion...
%PYTHON_PATH% src/fusion.py
if %ERRORLEVEL% neq 0 pause && exit /b %ERRORLEVEL%

echo [4/5] Executing Agglomerative Hierarchical Clustering...
%PYTHON_PATH% src/cluster.py
if %ERRORLEVEL% neq 0 pause && exit /b %ERRORLEVEL%

echo [5/5] Running evaluation metrics and network jitter stress test...
%PYTHON_PATH% src/evaluate.py
if %ERRORLEVEL% neq 0 pause && exit /b %ERRORLEVEL%

echo ========================================================
echo [OK] Pipeline finished successfully!
echo ========================================================
pause
