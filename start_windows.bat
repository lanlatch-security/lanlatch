@echo off
title LanLatch - Free Network Intrusion Detector
echo ==================================================
echo   LanLatch - Network Intrusion Detector & Blocker
echo ==================================================
echo.
where python >nul 2>nul
if %errorlevel% neq 0 (
    echo Python 3 is required. Download it free at https://www.python.org/downloads/
    pause
    exit /b 1
)
echo Starting LanLatch Agent on http://127.0.0.1:8765 ...
echo Tip: Right-click this file and choose "Run as administrator" to enable real firewall blocks.
echo.
python "%~dp0agent\lanlatch_agent.py" --port 8765
pause
