@echo off
rem IPIN one-click deploy for Windows: double-click this file.
rem Does: init identity, create share folder, register logon autostart
rem (scheduled task IPIN-Node), start node reporting to HQ now.
rem Usage: ipin-deploy.bat [/nopause] [hq:port]
setlocal
cd /d "%~dp0"
rem No author HQ baked in: pass your own as 2nd arg [hq:port].
set HQ=hq.example.com:8093
if not "%~2"=="" set HQ=%~2
if not exist ipin.exe (
  echo [IPIN] ipin.exe not found next to this script.
  if not "%~1"=="/nopause" pause
  exit /b 1
)
if not exist ipin-home mkdir ipin-home
if not exist share mkdir share
if not exist share\note.txt echo IPIN windows node %COMPUTERNAME% heartbeat knowledge report> share\note.txt
set IPIN_HOME=%~dp0ipin-home
echo [IPIN] init identity...
ipin.exe init %COMPUTERNAME%-pc
rem runner script used by autostart and by the immediate start below
> ipin-run.bat echo @echo off
>> ipin-run.bat echo cd /d "%%~dp0"
>> ipin-run.bat echo set IPIN_HOME=%%~dp0ipin-home
>> ipin-run.bat echo :loop
>> ipin-run.bat echo ipin.exe node %HQ% share ^>^> ipin-node.log 2^>^&1
>> ipin-run.bat echo timeout /t 10 /nobreak ^>nul
>> ipin-run.bat echo goto loop
echo [IPIN] register logon autostart task IPIN-Node...
schtasks /Create /TN "IPIN-Node" /SC ONLOGON /TR "\"%~dp0ipin-run.bat\"" /F
echo [IPIN] start node now -^> %HQ%
schtasks /Run /TN "IPIN-Node"
echo [IPIN] done. Log: ipin-node.log  Remove autostart: schtasks /Delete /TN "IPIN-Node" /F
if not "%~1"=="/nopause" pause
endlocal
