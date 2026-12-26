@echo off
py -3 -IB "%~dp0portable.py" %*
if errorlevel 1 (
  pause
  exit /b 1
)
