@echo off
title ADB Distraction Blocker
cd /d "%~dp0"
python adb_dashboard.py
if errorlevel 1 (
    echo.
    echo [ERROR] The app crashed. Make sure Python with Tkinter is installed.
    pause
)
