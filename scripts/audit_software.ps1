<#
.SYNOPSIS
  Read-only footprint audit for a Windows application. Finds every place the app
  may be registered: processes, services, drivers, scheduled tasks (including the
  ones hidden from Get-ScheduledTask), autostart, files, registry, protocols,
  shell extensions, AppX packages, firewall rules.
.DESCRIPTION
  Performs NO writes. Safe to run any time. Needs admin only for a few sections
  (TaskCache read, Appx -AllUsers); missing access is reported, not fatal.
.EXAMPLE
  .\audit_software.ps1 -Keyword MindDraw
  .\audit_software.ps1 -Keyword '360se|360huabao|mphelper' -Deep
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Keyword,
  [switch]$Deep,          # adds full-hive registry search and deep file scan (slower)
  [string]$ReportDir = (Join-Path $env:TEMP 'swaudit')
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if (-not (Test-Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$report = Join-Path $ReportDir ("audit_{0}_{1}.txt" -f ($Keyword -replace '[^\w]','_'), $stamp)
Set-Content -Path $report -Value "FOOTPRINT AUDIT  keyword=$Keyword  time=$(Get-Date)" -Encoding UTF8

function Section($name) {
  Add-Content -Path $report -Value ("`n===== {0} =====" -f $name) -Encoding UTF8
  Write-Host ("`n--- {0} ---" -f $name) -ForegroundColor Cyan
}
function Emit($text) {
  if ([string]::IsNullOrWhiteSpace($text)) { return }
  Add-Content -Path $report -Value $text -Encoding UTF8
  Write-Host $text
}
function EmitNone($note) { Emit ("  [none] " + $note) }
function Get-DefVal($nativePath) {
  # Reading the (default) value through the registry provider returns an empty string in
  # several real cases (Run sub-key form, shell\open\command), which silently hides the
  # command an auditor most needs. reg.exe returns it. Pass the NATIVE path ($key.Name),
  # never $key.PSPath - the provider prefix breaks reg.exe.
  $o = @(cmd /c ('reg query "{0}" /ve 2>nul' -f $nativePath) | Select-String 'REG_SZ') -join ' '
  if ($o -match 'REG_SZ\s+(.*)$') { return $Matches[1].Trim() }
  return ''
}

Write-Host ("Auditing keyword: {0}" -f $Keyword) -ForegroundColor Green

# ---------- 1. processes ----------
Section "1. PROCESSES"
$proc = @(Get-Process | Where-Object { $_.ProcessName -match $Keyword -or $_.Path -match $Keyword })
if ($proc.Count) { foreach ($p in $proc) { Emit ("  {0} PID={1} start={2} path={3}" -f $p.ProcessName, $p.Id, $p.StartTime, $p.Path) } }
else { EmitNone "processes" }

# ---------- 2. services + system drivers ----------
Section "2. SERVICES / SYSTEM DRIVERS"
$svc = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match $Keyword -or $_.PathName -match $Keyword })
if ($svc.Count) { foreach ($s in $svc) { Emit ("  SVC {0} [{1}] State={2} StartMode={3} PID={4}`n      path={5}" -f $s.Name, $s.DisplayName, $s.State, $s.StartMode, $s.ProcessId, $s.PathName) } }
else { EmitNone "services" }
$drv = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -match $Keyword -or $_.Name -match $Keyword })
if ($drv.Count) { foreach ($d in $drv) { Emit ("  DRV {0} State={1} StartMode={2} path={3}" -f $d.Name, $d.State, $d.StartMode, $d.PathName) } }
else { EmitNone "kernel drivers" }

# ---------- 3. scheduled tasks (two sources) ----------
Section "3. SCHEDULED TASKS"
$found = 0
$st = @(Get-ScheduledTask | Where-Object { $_.TaskName -match $Keyword -or ($_.Actions | ForEach-Object { $_.Execute }) -match $Keyword })
foreach ($t in $st) { $found++; Emit ("  TASK(visible) {0}{1} State={2} action={3}" -f $t.TaskPath, $t.TaskName, $t.State, (($t.Actions | ForEach-Object { $_.Execute }) -join ';')) }
# TaskCache is readable only when elevated; a task can exist here while invisible to Get-ScheduledTask.
$cache = @(cmd /c ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache" /f "{0}" /s /k 2>nul' -f $Keyword))
foreach ($l in $cache) { if ($l -match 'HKEY') { $found++; Emit ("  TASKCACHE {0}" -f $l.Trim()) } }
if (-not $found) { EmitNone "scheduled tasks (if the cache line is empty under a non-elevated run, re-run elevated)" }

# ---------- 4. autostart ----------
Section "4. AUTOSTART"
$found = 0
$runKeys = @(
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($k in $runKeys) {
  if (-not (Test-Path $k)) { continue }
  $key = Get-Item $k
  foreach ($vn in [string[]]$key.GetValueNames()) {
    $v = [string]$key.GetValue($vn)
    # Match name OR data: products often name the value after themselves while the command
    # points at cmd.exe / rundll32 / a generic interpreter, which is invisible to a data-only match.
    if ($vn -match $Keyword -or $v -match $Keyword) { $found++; Emit ("  RUN {0}\{1} = {2}" -f $k, $vn, $v) }
  }
  foreach ($sub in @(Get-ChildItem $k)) {          # Run also accepts sub-keys instead of values
    $cmd = Get-DefVal $sub.Name
    if ($sub.PSChildName -match $Keyword -or $cmd -match $Keyword) { $found++; Emit ("  RUN-SUBKEY {0} = {1}" -f $sub.Name, $cmd) }
  }
}
foreach ($sf in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run')) {
  if (Test-Path $sf) { Get-ChildItem $sf | Where-Object { $_.PSChildName -match $Keyword } | ForEach-Object { $found++; Emit ("  STARTUP {0}" -f $_.FullName) } }
}
if (-not $found) { EmitNone "autostart entries" }

# ---------- 5. files / folders ----------
Section "5. FILES AND FOLDERS"
$found = 0
$roots = @($env:APPDATA, $env:LOCALAPPDATA, 'C:\ProgramData', 'C:\Program Files', 'C:\Program Files (x86)', "$env:USERPROFILE\Desktop", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs")
# Custom install roots (C:\FooApp, D:\Tools\Foo) are common for in-house and small-vendor Windows
# tools, and they are exactly where a service binPath can point. Without a depth-1 sweep of every
# fixed drive the live install folder stays invisible to the whole audit.
foreach ($dv in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' })) {
  $rr = $dv.RootDirectory.FullName
  if ($roots -notcontains $rr) { $roots += $rr }
}
$locked = 0
foreach ($r in $roots) {
  if (-not (Test-Path -LiteralPath $r)) { continue }
  foreach ($d in @(Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue)) {
    if ($d.Name -match $Keyword) {
      $found++
      $files = @(Get-ChildItem $d.FullName -Recurse -File -Force -ErrorAction SilentlyContinue)
      if ($files.Count -eq 0) {
        # Empty listing on a folder that exists usually means the ACL blocks us, not that it is empty.
        $locked++
        Emit ("  DIR {0} | size unknown (unreadable - re-run elevated)" -f $d.FullName)
      } else {
        Emit ("  DIR {0} | {1:N1} MB | last={2}" -f $d.FullName, (($files | Measure-Object Length -Sum).Sum / 1MB), $d.LastWriteTime)
      }
    }
  }
}
$seenF = @{}
foreach ($r in ($roots + @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs"))) {
  if (-not (Test-Path -LiteralPath $r)) { continue }
  Get-ChildItem -LiteralPath $r -Depth 2 -Include *.exe, *.lnk, *.cmd -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $Keyword } | Select-Object -First 25 | ForEach-Object {
    # A drive-root sweep overlaps the named roots, so the same file can be reached twice.
    if ($seenF.ContainsKey($_.FullName)) { return }
    $seenF[$_.FullName] = $true
    $found++; Emit ("  FILE {0}" -f $_.FullName)
  }
}
if ($locked) { Emit ("  NOTE: {0} matched folder(s) could not be listed under the current ACL - re-run elevated before concluding 'no residue'" -f $locked) }
if (-not $found) { EmitNone "install/data folders" }

# ---------- 6. registry integration points ----------
Section "6. REGISTRY (targeted keys)"
$found = 0
$spots = @(
  'HKCU:\SOFTWARE', 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node',
  'HKCU:\SOFTWARE\Classes', 'HKLM:\SOFTWARE\Classes',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths',
  'HKCU:\SOFTWARE\Clients\StartMenuInternet', 'HKLM:\SOFTWARE\Clients\StartMenuInternet',
  'HKLM:\SOFTWARE\Microsoft\Tracing', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Tracing'
)
foreach ($s in $spots) {
  if (-not (Test-Path $s)) { continue }
  foreach ($c in @(Get-ChildItem $s)) { if ($c.PSChildName -match $Keyword) { $found++; Emit ("  KEY {0}" -f $c.Name) } }
}
foreach ($u in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
  if (-not (Test-Path $u)) { continue }
  foreach ($c in @(Get-ChildItem $u)) {
    $ip = Get-ItemProperty $c.PSPath
    if ($ip.DisplayName -match $Keyword -or $ip.Publisher -match $Keyword -or $c.PSChildName -match $Keyword) {
      $found++
      Emit ("  UNINSTALL name='{0}' ver={1} pub='{2}' key={3}`n      uninstall={4}" -f $ip.DisplayName, $ip.DisplayVersion, $ip.Publisher, $c.PSChildName, $ip.UninstallString)
    }
  }
}
foreach ($ra in @('HKCU:\SOFTWARE\RegisteredApplications', 'HKLM:\SOFTWARE\RegisteredApplications')) {
  if (-not (Test-Path $ra)) { continue }
  $key = Get-Item $ra
  foreach ($vn in [string[]]$key.GetValueNames()) { if ($vn -match $Keyword -or [string]$key.GetValue($vn) -match $Keyword) { $found++; Emit ("  RegisteredApplications {0}\{1}" -f $ra, $vn) } }
}
if (-not $found) { EmitNone "targeted keys" }

# ---------- 7. protocols and file associations ----------
Section "7. PROTOCOL HANDLERS AND FILE ASSOCIATIONS"
$found = 0
foreach ($base in @('HKCU:\SOFTWARE\Classes', 'HKLM:\SOFTWARE\Classes', 'HKLM:\SOFTWARE\WOW6432Node\Classes')) {
  if (-not (Test-Path $base)) { continue }
  foreach ($c in @(Get-ChildItem $base)) {
    if ($c.PSChildName -notmatch $Keyword) { continue }
    $cmdPath = Join-Path $c.Name 'shell\open\command'
    $cmd = Get-DefVal $cmdPath
    $found++; Emit ("  PROGID {0}  open={1}" -f $c.Name, $cmd)
  }
}
foreach ($ext in @('.htm','.html','.svg','.md','.pdf','.zip')) {
  $p = "HKCU:\SOFTWARE\Classes\$ext"
  if (Test-Path $p) {
    # Reading the default value through the provider is unreliable: use reg.exe.
    $v = (cmd /c ('reg query "HKCU\SOFTWARE\Classes\{0}" /ve 2>nul' -f $ext) | Select-String 'REG_SZ') -join ''
    if ($v -match $Keyword) { $found++; Emit ("  EXTENSION {0} -> {1}  (WILL BREAK IF YOU DELETE THE TARGET)" -f $ext, $v.Trim()) }
  }
}
if (-not $found) { EmitNone "protocol handlers / extension hijacks" }

# ---------- 8. shell extensions ----------
Section "8. SHELL EXTENSIONS"
$found = 0
foreach ($ap in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved')) {
  if (-not (Test-Path $ap)) { continue }
  $key = Get-Item $ap
  foreach ($vn in [string[]]$key.GetValueNames()) { if ([string]$key.GetValue($vn) -match $Keyword) { $found++; Emit ("  APPROVED {0}\{1} = {2}" -f $ap, $vn, $key.GetValue($vn)) } }
}
if ($Deep) {
  foreach ($root in @('HKLM:\SOFTWARE\Classes\CLSID', 'HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID', 'HKCU:\SOFTWARE\Classes\CLSID')) {
    $lines = @(cmd /c ('reg query "{0}" /f "{1}" /s /d 2>nul' -f ($root -replace ':',''), $Keyword))
    foreach ($l in $lines) { if ($l -match 'HKEY|REG_SZ') { $found++; Emit ("  CLSID {0}" -f $l.Trim()) } }
  }
}
$pkg = @(Get-AppxPackage | Where-Object { $_.Name -match $Keyword })
foreach ($p in $pkg) { $found++; Emit ("  APPX(current user) {0} | {1}" -f $p.Name, $p.PackageFullName) }
# -AllUsers needs elevation; without it the cmdlet throws Access Denied, which would
# otherwise pollute output and set a non-zero exit code.
try {
  $pkgAll = @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match $Keyword })
  foreach ($p in $pkgAll) { $found++; Emit ("  APPX(all users) {0}" -f $p.PackageFullName) }
} catch { Emit "  APPX(all users): needs elevation, skipped - re-run elevated to cover packaged extensions" }
try {
  $fw = @(Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program -match $Keyword })
  foreach ($f in $fw) { $found++; Emit ("  FIREWALL {0}" -f $f.Program) }
} catch { Emit "  FIREWALL: query needs elevation, skipped" }
if (-not $found) { EmitNone "shell extensions / appx / firewall rules" }

# ---------- 9. driver store ----------
Section "9. DRIVER STORE"
$lines = @(pnputil /enum-drivers 2>&1)
$found = 0
for ($i = 0; $i -lt $lines.Count; $i++) {
  if ($lines[$i] -match $Keyword) {
    $found++
    $start = [Math]::Max(0, $i - 4); $end = [Math]::Min($lines.Count - 1, $i + 3)
    Emit ("  DRIVER context around line {0}:" -f $i)
    for ($j = $start; $j -le $end; $j++) { Emit ("    {0}" -f $lines[$j]) }
  }
}
if (-not $found) { EmitNone "third-party drivers" }
Emit "`n  NOTE: a hit can be a false positive (GUID/version substrings). Read the Published Name and Provider Name before acting."

# ---------- 10. optional full-hive sweep ----------
if ($Deep) {
  Section "10. FULL-HIVE KEY SWEEP"
  $found = 0
  foreach ($hive in @('HKCU', 'HKLM')) {
    foreach ($l in @(cmd /c ('reg query {0} /f "{1}" /s /k 2>nul' -f $hive, $Keyword))) {
      if ($l -match 'HKEY') { $found++; Emit ("  {0}" -f $l.Trim()) }
    }
  }
  Emit ("  total keys: {0}" -f $found)
}

# ---------- summary ----------
Section "REPORT"
Add-Content -Path $report -Value ("report file: " + $report) -Encoding UTF8
Write-Host ("`nReport written to: {0}" -f $report) -ForegroundColor Green
Write-Host "Audit is read-only; nothing was changed." -ForegroundColor Yellow
