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
rem runner script used by autostart and by the immediate start below.
rem Bounded retries only: at most 5 starts, backoff 5/10/20/40s, then stop
rem (fused) instead of looping forever. Launched hidden via wscript so no
rem console window appears at logon or on restart.
> ipin-run.bat echo @echo off
>> ipin-run.bat echo cd /d "%%~dp0"
>> ipin-run.bat echo set IPIN_HOME=%%~dp0ipin-home
>> ipin-run.bat echo set /a TRIES=0
>> ipin-run.bat echo :loop
>> ipin-run.bat echo set /a TRIES+=1
>> ipin-run.bat echo ipin.exe node %HQ% share ^>^> ipin-node.log 2^>^&1
>> ipin-run.bat echo if %%TRIES%% GEQ 5 goto fused
>> ipin-run.bat echo if %%TRIES%% EQU 1 timeout /t 5 /nobreak ^>nul
>> ipin-run.bat echo if %%TRIES%% EQU 2 timeout /t 10 /nobreak ^>nul
>> ipin-run.bat echo if %%TRIES%% EQU 3 timeout /t 20 /nobreak ^>nul
>> ipin-run.bat echo if %%TRIES%% EQU 4 timeout /t 40 /nobreak ^>nul
>> ipin-run.bat echo goto loop
>> ipin-run.bat echo :fused
>> ipin-run.bat echo echo [IPIN] node stopped after 5 starts, not restarting ^>^> ipin-node.log
>> ipin-run.bat echo exit /b 1
rem hidden launcher: window style 0, waits for the runner to finish
> ipin-launch.vbs echo Set sh = CreateObject("WScript.Shell")
>> ipin-launch.vbs echo sh.CurrentDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
>> ipin-launch.vbs echo sh.Run "cmd /c ipin-run.bat", 0, True
echo [IPIN] register logon autostart task IPIN-Node...
schtasks /Create /TN "IPIN-Node" /SC ONLOGON /TR "wscript.exe //B \"%~dp0ipin-launch.vbs\"" /F
echo [IPIN] start node now -^> %HQ%
schtasks /Run /TN "IPIN-Node"
echo [IPIN] done. Log: ipin-node.log  Remove autostart: schtasks /Delete /TN "IPIN-Node" /F
if not "%~1"=="/nopause" pause
endlocal
