@echo off
rem IPIN unified tool (Windows): double-click = menu, args = subcommands.
rem Needs Python 3 (py launcher). PARTIAL, Windows real-device unverified.
setlocal
cd /d %~dp0
py -3 ipin-tool.pyz %*
if "%~1"=="" pause
