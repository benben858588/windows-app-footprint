<#
.SYNOPSIS
  Detection-coverage drill: plants inert markers in the known Windows persistence
  points, then measures whether an audit pass finds them and whether cleanup removes
  them all. Red-team here means "validate your own detector and uninstaller".
.DESCRIPTION
  Every payload is `cmd.exe /c exit 0`, which does nothing. Nothing is downloaded,
  nothing connects out, nothing is obfuscated, and no artifact is hidden from
  enumeration. Removing the marker is the point of the exercise, so leaving a
  "resistant" implementation behind would defeat it.

  Point IDs map 1:1 to red-team-drill.md (same folder) section 2.
  P05 / P06 / P07 / P14 need elevation: pass -IncludePrivileged and launch this
  script through ..\scripts\run_elevated.ps1.
.EXAMPLE
  .\purple_probe.ps1 -Action plant -DryRun
  .\purple_probe.ps1 -Action plant -IncludePrivileged
  ..\scripts\audit_software.ps1 -Keyword 'PTProbe'
  .\purple_probe.ps1 -Action status
  .\purple_probe.ps1 -Action clean
#>
param(
  [Parameter(Mandatory = $true)][ValidateSet('plant','clean','status')][string]$Action,
  [switch]$IncludePrivileged,
  [switch]$DryRun
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$payload = 'C:\Windows\System32\cmd.exe /c exit 0'
$dir = Join-Path $env:TEMP 'ptprobe'
$log = Join-Path $env:TEMP ("ptprobe_{0}_{1}.log" -f $Action, (Get-Date -Format 'yyyyMMdd_HHmmss'))
Set-Content -Path $log -Value ("{0} start dryrun={1}" -f $Action, $DryRun) -Encoding UTF8

function Log($m) {
  $line = ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m)
  Add-Content -Path $log -Value $line -Encoding UTF8
  Write-Host $line
}
function RegQ($nativePath, $name) {
  if ($name) { cmd /c ('reg query "{0}" /v "{1}" >nul 2>&1' -f $nativePath, $name) }
  else { cmd /c ('reg query "{0}" >nul 2>&1' -f $nativePath) }
  return ($LASTEXITCODE -eq 0)
}

$runKey   = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$runOnce  = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
$appPaths = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
$startupLnk = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\PTProbe-04.lnk'
$desktopLnk = Join-Path $env:USERPROFILE 'Desktop\PTProbe-13.lnk'
$startMenu  = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\PTProbe'
$dataRoam   = Join-Path $env:APPDATA 'PTProbe'
$dataLocal  = Join-Path $env:LOCALAPPDATA 'PTProbeData'

# kind: regvalue | regkey | file | task | service
$probes = @(
  @{ Id='P01'; Kind='regvalue'; Path=$runKey;                Name='PTProbe-01'; Priv=$false; Note='Run value' }
  @{ Id='P02'; Kind='regkey';   Path=($runKey + '\PTProbe-02');                  Priv=$false; Note='command in a Run SUBKEY default value' }
  @{ Id='P03'; Kind='regvalue'; Path=$runOnce;               Name='PTProbe-03'; Priv=$false; Note='RunOnce value' }
  @{ Id='P04'; Kind='file';     Path=$startupLnk;                               Priv=$false; Note='Startup folder shortcut' }
  @{ Id='P05'; Kind='task';     Path='PTProbe-05';                              Priv=$true;  Note='scheduled task, Ready' }
  @{ Id='P06'; Kind='task';     Path='PTProbe-06';                              Priv=$true;  Note='scheduled task, Disabled (tests enabled-only filtering)' }
  @{ Id='P07'; Kind='service';  Path='PTProbeSvc07';                            Priv=$true;  Note='service, start=demand' }
  @{ Id='P08'; Kind='regkey';   Path=($appPaths + '\PTProbe-08.exe');            Priv=$false; Note='App Paths entry' }
  @{ Id='P09'; Kind='regkey';   Path='HKCU\SOFTWARE\Classes\PTProbe.File.1';     Priv=$false; Artifacts=@(@{Kind='regkey';Path='HKCU\SOFTWARE\Classes\PTProbe.File.1'}, @{Kind='regkey';Path='HKCU\SOFTWARE\Classes\.ptp'}); Note='own ProgID + .ptp fallback (never touches existing extensions)' }
  @{ Id='P10'; Kind='regkey';   Path='HKCU\SOFTWARE\Classes\ptprobe';            Priv=$false; Note='URL protocol handler' }
  @{ Id='P11'; Kind='regvalue'; Path='HKCU\SOFTWARE\RegisteredApplications'; Name='PTProbe-11'; Priv=$false; Note='default-apps list entry' }
  @{ Id='P12'; Kind='file';     Path=(Join-Path $dataRoam 'webview\index.dat');  Priv=$false; Artifacts=@(@{Kind='file';Path=$dataRoam}, @{Kind='file';Path=$dataLocal}); Note='data dirs incl. webview/log/UserData' }
  @{ Id='P13'; Kind='file';     Path=$desktopLnk;                                 Priv=$false; Artifacts=@(@{Kind='file';Path=$desktopLnk}, @{Kind='file';Path=$startMenu}); Note='desktop + start-menu shortcuts' }
  @{ Id='P14'; Kind='regkey';   Path='HKLM\SOFTWARE\WOW6432Node\Microsoft\Tracing\PTProbe07_RASAPI32'; Priv=$true; Note='ETW tracing residue' }
)

function Get-Artifacts($p) {
  # One point can own several artefacts. Presence must be "any of them", otherwise a partial
  # uninstall makes the point look absent and the remaining artefacts are never cleaned.
  if ($p.Artifacts) { return $p.Artifacts }
  return @(@{ Kind = $p.Kind; Path = $p.Path; Name = $p.Name })
}
function Test-Probe($p) {
  foreach ($a in (Get-Artifacts $p)) {
    switch ($a.Kind) {
      'regvalue' { if (RegQ $a.Path $a.Name) { return $true } }
      'regkey'   { if (RegQ $a.Path $null) { return $true } }
      'file'     { if (Test-Path -LiteralPath $a.Path) { return $true } }
      'task'     { cmd /c ('schtasks /query /tn "{0}" >nul 2>&1' -f $a.Path); if ($LASTEXITCODE -eq 0) { return $true } }
      'service'  { if (Get-Service -Name $a.Path -ErrorAction SilentlyContinue) { return $true } }
    }
  }
  return $false
}
function Remove-Artifact($a) {
  switch ($a.Kind) {
    'regvalue' { cmd /c ('reg delete "{0}" /v "{1}" /f >nul 2>&1' -f $a.Path, $a.Name) }
    'regkey'   { cmd /c ('reg delete "{0}" /f >nul 2>&1' -f $a.Path) }
    'file'     { if (Test-Path -LiteralPath $a.Path) { Remove-Item -LiteralPath $a.Path -Recurse -Force -ErrorAction SilentlyContinue } }
    'task'     { cmd /c ('schtasks /delete /tn "{0}" /f >nul 2>&1' -f $a.Path) }
    'service'  { & sc.exe delete $a.Path | Out-Null }
  }
}

function New-Lnk($target, $argLine, $dest) {
  $ws = New-Object -ComObject WScript.Shell
  $sc = $ws.CreateShortcut($dest)
  $sc.TargetPath = $target
  $sc.Arguments = $argLine
  $sc.Description = 'PTProbe drill marker - safe to delete'
  $sc.Save()
}

function Do-Plant {
  foreach ($p in $probes) {
    if ($p.Priv -and -not $IncludePrivileged) { Log ("{0} SKIP  privileged, add -IncludePrivileged" -f $p.Id); continue }
    if (Test-Probe $p) { Log ("{0} ALREADY present" -f $p.Id); continue }
    if ($DryRun) { Log ("{0} would plant: {1} @ {2}" -f $p.Id, $p.Note, $p.Path); continue }
    switch ($p.Kind) {
      'regvalue' { cmd /c ('reg add "{0}" /v "{1}" /t REG_SZ /d "{2}" /f >nul 2>&1' -f $p.Path, $p.Name, $payload) }
      'regkey' {
        if ($p.Id -eq 'P09') {
          cmd /c ('reg add "HKCU\SOFTWARE\Classes\.ptp" /ve /d "PTProbe.File.1" /f >nul 2>&1')
          cmd /c ('reg add "HKCU\SOFTWARE\Classes\PTProbe.File.1\shell\open\command" /ve /d "{0}" /f >nul 2>&1' -f $payload)
        } elseif ($p.Id -eq 'P10') {
          cmd /c ('reg add "HKCU\SOFTWARE\Classes\ptprobe\shell\open\command" /ve /d "{0} %1" /f >nul 2>&1' -f $payload)
        } elseif ($p.Id -eq 'P08') {
          cmd /c ('reg add "{0}" /ve /d "C:\Windows\System32\cmd.exe" /f >nul 2>&1' -f $p.Path)
          cmd /c ('reg add "{0}" /v Path /d "C:\Windows\System32" /f >nul 2>&1' -f $p.Path)
        } elseif ($p.Id -eq 'P14') {
          # real residue: bare Tracing subkey, no default value
          cmd /c ('reg add "{0}" /f >nul 2>&1' -f $p.Path)
        } else {
          cmd /c ('reg add "{0}" /ve /d "{1}" /f >nul 2>&1' -f $p.Path, $payload)
        }
      }
      'file' {
        if ($p.Id -eq 'P04' -or $p.Id -eq 'P13') {
          if ($p.Id -eq 'P13') {
            New-Item -ItemType Directory -Path $startMenu -Force | Out-Null
            New-Lnk 'C:\Windows\System32\cmd.exe' '/c exit 0' (Join-Path $startMenu 'PTProbe-13b.lnk')
          } else {
            New-Lnk 'C:\Windows\System32\cmd.exe' '/c exit 0' $p.Path
          }
          if ($p.Id -eq 'P13') { New-Lnk 'C:\Windows\System32\cmd.exe' '/c exit 0' $desktopLnk }
        } else {
          # create every parent directory first: Set-Content silently fails on a missing one
          New-Item -ItemType Directory -Path (Split-Path $p.Path -Parent) -Force | Out-Null
          New-Item -ItemType Directory -Path (Join-Path $dataRoam 'log') -Force | Out-Null
          New-Item -ItemType Directory -Path (Join-Path $dataRoam 'UserData') -Force | Out-Null
          New-Item -ItemType Directory -Path $dataLocal -Force | Out-Null
          Set-Content -LiteralPath $p.Path -Value 'PTProbe drill marker' -Encoding UTF8
          Set-Content -LiteralPath (Join-Path $dataRoam 'log\app.log') -Value 'PTProbe drill marker' -Encoding UTF8
          Set-Content -LiteralPath (Join-Path $dataLocal 'cache.dat') -Value 'PTProbe drill marker' -Encoding UTF8
          # verify AFTER writing, never before
          if (-not (Test-Path -LiteralPath $p.Path)) { Log ("{0} !! file still missing after write" -f $p.Id) }
        }
      }
      'task' {
        cmd /c ('schtasks /create /tn "{0}" /tr "{1}" /sc once /st 23:59 /f >nul 2>&1' -f $p.Path, $payload)
        if ($p.Id -eq 'P06') { cmd /c ('schtasks /change /tn "{0}" /disable >nul 2>&1' -f $p.Path) }
      }
      'service' {
        & sc.exe create $p.Path binPath= $payload start= demand DisplayName= "PTProbe drill service" | Out-Null
      }
    }
    if ($p.Id -eq 'P14') { cmd /c ('reg add "{0}" /f >nul 2>&1' -f $p.Path) }
    Log ("{0} planted ({1}) -> verify {2}" -f $p.Id, $p.Note, (Test-Probe $p))
  }
}

function Do-Clean {
  foreach ($p in $probes) {
    if (-not (Test-Probe $p)) { Log ("{0} absent" -f $p.Id); continue }
    if ($p.Priv -and -not $IncludePrivileged) { Log ("{0} SKIP  needs -IncludePrivileged (elevated)" -f $p.Id); continue }
    if ($DryRun) { Log ("{0} would remove: {1}" -f $p.Id, $p.Path); continue }
    foreach ($a in (Get-Artifacts $p)) { Remove-Artifact $a }
    Log ("{0} removed -> verify {1}" -f $p.Id, (-not (Test-Probe $p)))
  }
  $left = @($probes | Where-Object { Test-Probe $_ })
  Log ("cleanup result: {0} of {1} markers still present" -f $left.Count, $probes.Count)
}

function Do-Status {
  $present = 0
  foreach ($p in $probes) {
    $ok = Test-Probe $p
    if ($ok) { $present++ }
    Log ("{0,-4} {1,-8} {2}" -f $p.Id, $(if ($ok) { 'PRESENT' } else { 'missing' }), $p.Note)
  }
  Log ("planted markers on disk: {0} / {1}" -f $present, $probes.Count)

  # Cross-check against the newest audit report to derive the detection rate.
  $rep = @(Get-ChildItem (Join-Path $env:TEMP 'swaudit\audit_*.txt') | Sort-Object LastWriteTime -Descending) | Select-Object -First 1
  if ($rep) {
    $body = Get-Content $rep.FullName -Raw
    $detected = 0
    $missed = @()
    foreach ($p in $probes) {
      if (-not (Test-Probe $p)) { continue }
      # Identifier to search for in the report. Matching a path leaf blindly is wrong:
      # a Run value's path leaf is "Run", which appears in every report and fakes a hit.
      $key = switch ($p.Kind) {
        'regvalue' { $p.Name }
        'task'     { $p.Path }
        'service'  { $p.Path }
        default    { if ($p.Id -eq 'P12') { 'PTProbe' } else { Split-Path $p.Path -Leaf } }
      }
      if ($body -match [regex]::Escape($key)) { $detected++ } else { $missed += $p.Id }
    }
    Log ("audit report used: {0}" -f $rep.Name)
    Log ("detection rate: {0} / {1} present markers ({2:N0}%)" -f $detected, $present, $(if ($present) { $detected * 100 / $present } else { 0 }))
    if ($missed.Count) { Log ("NOT DETECTED by audit: {0}" -f ($missed -join ', ')) }
  } else {
    Log "no audit report found - run ..\scripts\audit_software.ps1 -Keyword PTProbe first"
  }
}

switch ($Action) {
  'plant'  { Do-Plant }
  'clean'  { Do-Clean }
  'status' { Do-Status }
}
Log ("END action={0}" -f $Action)
Log ("log: {0}" -f $log)
