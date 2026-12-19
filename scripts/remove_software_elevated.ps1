<#
.SYNOPSIS
  Removes a Windows application footprint that audit_software.ps1 already identified.
  Runs in the order that actually works: service -> processes -> AppX/COM unregister ->
  registry -> folders. Supports -DryRun so you can verify the plan before touching anything.
.DESCRIPTION
  Registry deletion goes through reg.exe, not the PowerShell provider, because a path
  written as 'HKCU\...' (missing the colon) fails SILENTLY under -ErrorAction SilentlyContinue.
  Each step is verified after execution and the log is flushed line by line, so a crash
  or a cancelled UAC prompt still leaves a partial record.
  Must be started elevated for HKLM, Program Files and scheduled tasks.
.EXAMPLE
  # 1) preview
  .\remove_software_elevated.ps1 -DryRun -ProcessName 'MindDraw.*' -Dir 'C:\Program Files (x86)\MindDraw'
  # 2) launch elevated (see run_elevated.ps1)
  .\run_elevated.ps1 -Script .\remove_software_elevated.ps1 -Args @('-ProcessName','MindDraw.*','-Dir','C:\Program Files (x86)\MindDraw','-RestartExplorer')
#>
param(
  [string[]]$ProcessName = @(),
  [string[]]$Service     = @(),
  [string[]]$Task        = @(),
  [string[]]$AppX        = @(),
  [string[]]$ComDll      = @(),
  [string[]]$RegKey      = @(),   # HKLM\... or HKCU\... literal paths
  [string[]]$Dir         = @(),
  [string[]]$File        = @(),
  [string[]]$Extension   = @(),   # extensions whose fallback default points at the doomed ProgID
  [string]$FallbackProgId = '',   # replacement target, e.g. ChromeCoreHTM / ChromeHTML / MSEdgeHTM
  [switch]$RestartExplorer,       # needed when a shell-extension DLL is held by explorer.exe
  [switch]$DryRun,
  [string]$LogFile = (Join-Path $env:TEMP ("swremove_{0}.log" -f (Get-Date -Format 'yyyyMMdd_HHmmss')))
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Set-Content -Path $LogFile -Value ("start {0}  DryRun={1}" -f (Get-Date), $DryRun) -Encoding UTF8

function Log($m) {
  $line = ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m)
  Add-Content -Path $LogFile -Value $line -Encoding UTF8
  Write-Host $line
}
function KeyExists($nativePath) {
  cmd /c ('reg query "{0}" >nul 2>&1' -f $nativePath)
  return ($LASTEXITCODE -eq 0)
}
function GetDefaultValue($nativePath) {
  # provider-based reads of the (default) value are unreliable; reg.exe is authoritative
  $raw = cmd /c ('reg query "{0}" /ve 2>nul' -f $nativePath) | Select-String 'REG_SZ'
  if (-not $raw) { return '' }
  return (($raw -join '') -replace '.*REG_SZ\s*','').Trim()
}

if ($DryRun) { Log "DRY RUN - nothing will be deleted" }

# ---------- 1. services first, otherwise they respawn the processes ----------
foreach ($s in $Service) {
  $svc = Get-Service -Name $s -ErrorAction SilentlyContinue
  if (-not $svc) { Log ("SVC  absent   {0}" -f $s); continue }
  if ($DryRun) { Log ("SVC  would stop+delete {0} (state={1}, startmode={2})" -f $s, $svc.Status, $svc.StartType); continue }
  Stop-Service -Name $s -Force
  & sc.exe delete $s | Out-Null
  Log ("SVC  {0} {1}" -f $(if (Get-Service -Name $s -ErrorAction SilentlyContinue) { 'FAILED  ' } else { 'deleted ' }), $s)
}

# ---------- 2. processes, twice, because watchdogs respawn ----------
1..2 | ForEach-Object {
  foreach ($pat in $ProcessName) {
    @(Get-Process | Where-Object { $_.ProcessName -match $pat }) | ForEach-Object {
      if ($DryRun) { Log ("PROC would kill {0} PID={1}" -f $_.ProcessName, $_.Id); return }
      Stop-Process -Id $_.Id -Force
      Log ("PROC killed {0} PID={1}" -f $_.ProcessName, $_.Id)
    }
  }
  Start-Sleep -Seconds 2
}
$alive = @(Get-Process | Where-Object { $n = $_.ProcessName; ($ProcessName | Where-Object { $n -match $_ }).Count -gt 0 })
Log ("PROC remaining after two passes: {0}" -f $alive.Count)

# ---------- 3. scheduled tasks ----------
foreach ($t in $Task) {
  if ($DryRun) { Log ("TASK would delete {0}" -f $t); continue }
  $o = cmd /c ('schtasks /delete /tn "{0}" /f 2>&1' -f $t)
  Log ("TASK {0} -> {1}" -f $t, (($o | Select-Object -First 1)))
  # a task registered only in the cache still needs the Tree key removed
  $tree = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\' + $t
  if (KeyExists $tree) { cmd /c ('reg delete "{0}" /f >nul 2>&1' -f $tree); Log ("TASK cache tree key removed: {0}" -f (-not (KeyExists $tree))) }
}

# ---------- 4. AppX packaged shell extensions ----------
foreach ($a in $AppX) {
  try { $pkg = @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match $a }) }
  catch { Log "APPX needs elevation (Get-AppxPackage -AllUsers denied) - re-run elevated"; continue }
  if (-not $pkg) { Log ("APPX absent {0}" -f $a); continue }
  foreach ($p in $pkg) {
    if ($DryRun) { Log ("APPX would remove {0}" -f $p.PackageFullName); continue }
    Remove-AppxPackage -Package $p.PackageFullName
    Log ("APPX removed {0} -> {1}" -f $p.Name, (-not @(Get-AppxPackage | Where-Object { $_.PackageFullName -eq $p.PackageFullName }).Count))
  }
}

# ---------- 5. unregister classic COM shell extensions before deleting the DLL ----------
foreach ($dll in $ComDll) {
  if (-not (Test-Path -LiteralPath $dll)) { Log ("COM absent {0}" -f $dll); continue }
  if ($DryRun) { Log ("COM would regsvr32 /u {0}" -f $dll); continue }
  & regsvr32 /u /s $dll | Out-Null
  Log ("COM regsvr32 /u exit={0} {1}" -f $LASTEXITCODE, (Split-Path $dll -Leaf))
}

# ---------- 5.5 repoint extension fallback BEFORE deleting the ProgID ----------
# Without this, double-clicking .htm/.html/.md can stop working: the fallback default
# value still names a ProgID that no longer exists.
if ($Extension.Count) {
  if (-not $FallbackProgId) {
    Log "EXT  WARNING: -Extension given but -FallbackProgId is empty; fallback values will be CLEARED, which may leave no handler"
  }
  foreach ($e in $Extension) {
    $p = 'HKCU\SOFTWARE\Classes\' + $e
    $cur = GetDefaultValue $p
    if (-not $cur) { Log ("EXT  {0} has no fallback value, skipped" -f $e); continue }
    if ($DryRun) { Log ("EXT  would repoint {0} : {1} -> {2}" -f $e, $cur, $FallbackProgId); continue }
    if ($FallbackProgId) {
      cmd /c ('reg add "{0}" /ve /d "{1}" /f >nul 2>&1' -f $p, $FallbackProgId)
    } else {
      cmd /c ('reg delete "{0}" /ve /f >nul 2>&1' -f $p)
    }
    $now = GetDefaultValue $p
    Log ("EXT  {0} : {1} -> {2}" -f $e, $cur, $(if ($now) { $now } else { '(cleared)' }))
  }
}

# ---------- 6. registry ----------
foreach ($k in $RegKey) {
  if (-not (KeyExists $k)) { Log ("REG  absent  {0}" -f $k); continue }
  if ($DryRun) { Log ("REG  would delete {0}" -f $k); continue }
  cmd /c ('reg delete "{0}" /f >nul 2>&1' -f $k)
  Log ("REG  {0} {1}" -f $(if (KeyExists $k) { 'FAILED  ' } else { 'deleted ' }), $k)
}

# ---------- 7. folders and files ----------
$targets = @()
foreach ($d in $Dir)  { if (Test-Path -LiteralPath $d) { $targets += $d } }
foreach ($f in $File) { if (Test-Path -LiteralPath $f) { $targets += $f } }
if ($Dir)  { foreach ($d in $Dir)  { if (-not (Test-Path -LiteralPath $d)) { Log ("DIR  absent  {0}" -f $d) } } }
if ($File) { foreach ($f in $File) { if (-not (Test-Path -LiteralPath $f)) { Log ("FILE absent  {0}" -f $f) } } }

foreach ($t in $targets) {
  if ($DryRun) { Log ("PATH would delete {0}" -f $t); continue }
  if (Test-Path -LiteralPath $t -PathType Container) {
    & takeown /f $t /r /d y | Out-Null
    & icacls $t /grant '*S-1-5-32-544:F' /t /q /c | Out-Null
  }
  cmd /c ('rmdir /s /q "{0}"' -f $t) 2>&1 | Out-Null
  if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Recurse -Force }
  if ((Test-Path -LiteralPath $t) -and $RestartExplorer) {
    # Shell-extension DLLs stay mapped into explorer.exe even after regsvr32 /u.
    Log "PATH locked (likely held by explorer.exe) - restarting explorer and retrying"
    Get-Process -Name explorer | Stop-Process -Force
    Start-Sleep -Seconds 3
    cmd /c ('rmdir /s /q "{0}"' -f $t) 2>&1 | Out-Null
    Remove-Item -LiteralPath $t -Recurse -Force
    if (-not (Get-Process -Name explorer)) { Start-Process explorer.exe }
  }
  Log ("PATH {0} {1}" -f $(if (Test-Path -LiteralPath $t) { 'STILL THERE ' } else { 'deleted       ' }), $t)
}

# ---------- 8. verification ----------
Log "--- verify ---"
Log ("processes left : {0}" -f @(Get-Process | Where-Object { $n = $_.ProcessName; ($ProcessName | Where-Object { $n -match $_ }).Count -gt 0 }).Count)
foreach ($k in $RegKey) { if (KeyExists $k) { Log ("verify REG still present: {0}" -f $k) } }
foreach ($d in $Dir)  { if (Test-Path -LiteralPath $d) { Log ("verify DIR still present: {0}" -f $d) } }
Log ("done {0}" -f (Get-Date -Format 'HH:mm:ss'))
Log ("log: {0}" -f $LogFile)
