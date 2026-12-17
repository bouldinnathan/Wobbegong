@echo off
setlocal DisableDelayedExpansion

py -3 -c "import operator, sys; raise SystemExit(not operator.ge(sys.version_info, (3, 10)))" >nul 2>&1
if not errorlevel 1 goto launch_py

where python3 >nul 2>&1
if errorlevel 1 goto check_python
python3 -c "import operator, sys; raise SystemExit(not operator.ge(sys.version_info, (3, 10)))" >nul 2>&1
if not errorlevel 1 goto launch_python3

:check_python
where python >nul 2>&1
if errorlevel 1 goto missing_python
python -c "import operator, sys; raise SystemExit(not operator.ge(sys.version_info, (3, 10)))" >nul 2>&1
if not errorlevel 1 goto launch_python

:missing_python
echo Wobbegong Headless requires Python 3.10 or newer. 1>&2
exit /b 9009

:launch_py
py -3 -I "%~dp0wobbegong-headless" %*
exit /b %errorlevel%

:launch_python3
python3 -I "%~dp0wobbegong-headless" %*
exit /b %errorlevel%

:launch_python
python -I "%~dp0wobbegong-headless" %*
exit /b %errorlevel%
