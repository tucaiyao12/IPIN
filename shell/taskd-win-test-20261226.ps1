$ErrorActionPreference = "Continue"
$base = "E:\yaoyao-work\ipin-taskD-20261226b"
$exe = "$base\ipin.exe"
$port = 18200
$addr = "127.0.0.1:$port"
New-Item -ItemType Directory -Force -Path "$base\hq","$base\node","$base\stranger","$base\share" | Out-Null
Set-Content -Path "$base\share\note.txt" -Value "taskdmarker20261226 windows isolated note" -Encoding ascii
Write-Output "== exe =="
Get-Item $exe | Select-Object FullName,Length,LastWriteTime | Format-List | Out-String
certutil -hashfile $exe SHA256
function Run-Ipin($homeDir, [string[]]$a) {
  $env:IPIN_HOME = $homeDir
  $out = & $exe @a 2>&1 | Out-String
  [Console]::WriteLine(("rc={0} ipin {1}`n{2}" -f $LASTEXITCODE, ($a -join " "), $out.Trim()))
  return $out
}
Write-Output "== caps =="
Run-Ipin "$base\node" @("caps") | Out-Null
Write-Output "== init (CryptGenRandom path; /dev/urandom would fail on Windows) =="
$hqOut = Run-Ipin "$base\hq" @("init","taskd-hq")
$nodeOut = Run-Ipin "$base\node" @("init","taskd-node")
Run-Ipin "$base\stranger" @("init","taskd-stranger") | Out-Null
$nodeId = (($nodeOut -split "`n") | Where-Object { $_ -match "^id: " }) -replace "^id: ",""
$nodeId = $nodeId.Trim()
Write-Output "nodeId=$nodeId"
Write-Output "== start isolated HQ =="
$env:IPIN_HOME = "$base\hq"
$hqProc = Start-Process -FilePath $exe -ArgumentList @("hq","$port","--role","mid") -RedirectStandardOutput "$base\hq.out.log" -RedirectStandardError "$base\hq.err.log" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
Write-Output "hqPid=$($hqProc.Id) exited=$($hqProc.HasExited)"
try {
  Write-Output "== unapproved node report (expect pending) =="
  Run-Ipin "$base\node" @("node",$addr,"$base\share","--once") | Out-Null
  Write-Output "== stranger search (expect pending denied) =="
  Run-Ipin "$base\stranger" @("search",$addr,"taskdmarker20261226") | Out-Null
  Write-Output "== node join request (expect rc3 pending) =="
  Run-Ipin "$base\node" @("join",$addr,"node","mid","--id","join-taskd-0001") | Out-Null
  Write-Output "== stranger self-approve (expect denied) =="
  Run-Ipin "$base\stranger" @("approve",$addr,"join-taskd-0001",$nodeId,"node","mid","approve","--yes") | Out-Null
  Write-Output "== owner approve =="
  Run-Ipin "$base\hq" @("approve",$addr,"join-taskd-0001",$nodeId,"node","mid","approve","--yes") | Out-Null
  Write-Output "== approved node report =="
  Run-Ipin "$base\node" @("node",$addr,"$base\share","--once") | Out-Null
  Write-Output "== approved search =="
  Run-Ipin "$base\node" @("search",$addr,"taskdmarker20261226") | Out-Null
  Write-Output "== stranger search after approval (expect pending denied) =="
  Run-Ipin "$base\stranger" @("search",$addr,"taskdmarker20261226") | Out-Null
  Write-Output "== start node daemon for capability call =="
  $env:IPIN_HOME = "$base\node"
  $nodeProc = Start-Process -FilePath $exe -ArgumentList @("node",$addr,"$base\share") -RedirectStandardOutput "$base\node.out.log" -RedirectStandardError "$base\node.err.log" -PassThru -WindowStyle Hidden
  Start-Sleep -Seconds 3
  Write-Output "nodePid=$($nodeProc.Id) exited=$($nodeProc.HasExited)"
  Write-Output "== call status from HQ identity =="
  Run-Ipin "$base\hq" @("call",$addr,"taskd-node","status") | Out-Null
  Write-Output "== call light.sim L3 no confirm (expect denied) =="
  Run-Ipin "$base\hq" @("call",$addr,"taskd-node","light.sim","on") | Out-Null
  Write-Output "== call status from stranger (expect pending denied) =="
  Run-Ipin "$base\stranger" @("call",$addr,"taskd-node","status") | Out-Null
  if (-not $nodeProc.HasExited) { Stop-Process -Id $nodeProc.Id -Force; Write-Output "node daemon stopped" }
} finally {
  if (-not $hqProc.HasExited) { Stop-Process -Id $hqProc.Id -Force; Write-Output "isolated HQ stopped" }
}
Write-Output "== hq log tail =="
Get-Content "$base\hq.out.log" -Tail 15 -ErrorAction SilentlyContinue
Get-Content "$base\hq.err.log" -Tail 5 -ErrorAction SilentlyContinue
Write-Output "== node log tail =="
Get-Content "$base\node.out.log" -Tail 10 -ErrorAction SilentlyContinue
Write-Output "== other ipin processes still running (deploy untouched) =="
Get-Process ipin -ErrorAction SilentlyContinue | Select-Object Id,Path,StartTime | Format-List | Out-String
Write-Output "DONE"
