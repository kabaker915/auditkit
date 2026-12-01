@echo off
rem auditkit 快捷启动（Windows）
rem   run.bat                      扫描自带靶场
rem   run.bat D:\code\project      扫描指定目录
setlocal
cd /d "%~dp0"

set PY=python
%PY% -c "import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)" >nul 2>nul
if errorlevel 1 (
    where py >nul 2>nul
    if not errorlevel 1 set PY=py
)

set TARGET=%~1
if "%TARGET%"=="" set TARGET=examples\vulnerable_demo
if "%TARGET:~0,1%"=="-" set TARGET=examples\vulnerable_demo

%PY% auditkit.py scan "%TARGET%" -f html,md
if errorlevel 2 pause
endlocal
