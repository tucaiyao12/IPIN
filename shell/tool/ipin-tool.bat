@echo off
rem IPIN unified tool (Windows): double-click = menu, args = subcommands.
rem Needs Python 3 (py launcher). PARTIAL, Windows real-device unverified.
rem Prefer the bundled pyz; a fresh source clone has no pyz
rem (binaries are not in git), so fall back to the source entry.
rem All paths quoted: "%~dp0" can contain spaces (e.g. C:\Program Files\...).
setlocal
cd /d "%~dp0"
if exist "%~dp0ipin-tool.pyz" (
  py -3 "%~dp0ipin-tool.pyz" %*
) else (
  py -3 "%~dp0ipin_tool.py" %*
)
if "%~1"=="" pause
