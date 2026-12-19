<#
.SYNOPSIS
  Uninstaller self-test: audits an installed product, runs the VENDOR uninstaller
  silently, audits again, and classifies every leftover as an uninstaller defect.
.DESCRIPTION
  This script deletes nothing itself. The only destructive step is invoking the
  product's own uninstaller, because that is the object under test. The value comes
  from the second audit: a leftover autostart entry whose target is gone is a
  guaranteed PUA flag, and a file association still pointing at a deleted binary is
  a user-visible breakage (double-click does nothing).

  Phases:
    baseline - audit while installed, store the report path
    uninstall - locate and run the vendor uninstaller (registry-derived or explicit)
    verdict  - audit again, diff, score, list fixes
    all      - baseline -> uninstall -> verdict  (default)

  Run elevated for a trustworthy verdict: TaskCache and Appx -AllUsers are otherwise
  unreadable, so leftover counts stay a lower bound.
.EXAMPLE
  .\uninstall_selftest.ps1 -Keyword 'MyApp' -SilentArgs '/VERYSILENT','/NORESTART'
  .\uninstall_selftest.ps1 -Keyword 'MyApp' -Phase baseline
  .\uninstall_selftest.ps1 -Keyword 'MyApp' -Phase verdict
#>
param(
  [Parameter(Mandatory = $true)][string]$Keyword,
  [ValidateSet('baseline','uninstall','verdict','all')][string]$Phase = 'all',
  [string[]]$SilentArgs = @(),
  [string]$Uninstaller = '',
  [string]$BeforeReport = '',
  [string[]]$AllowResidue = @(),
  [switch]$Deep,
  [switch]$Interactive,      # let the vendor UI show (default tries to stay hidden)
  [switch]$DryRun,           # show what would run, change nothing
  [int]$WaitSeconds = 180,
  [string]$OutDir = (Join-Path $env:TEMP 'swtest')
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$auditScript = Join-Path $here 'audit_software.ps1'
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$safe = ($Keyword -replace '[^\w]', '_')
$LogFile = Join-Path $OutDir ("swtest_{0}_{1}.log" -f $safe, $stamp)
Set-Content -Path $LogFile -Value ("selftest start {0} keyword={1} phase={2} dry={3}" -f (Get-Date), $Keyword, $Phase, $DryRun) -Encoding UTF8
$state = Join-Path $OutDir ("{0}.baseline.txt" -f $safe)
$Rank = @{ LOW = 1; MEDIUM = 2; HIGH = 3; CRITICAL = 4 }

function Log($m) {
  $line = ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m)
  Add-Content -Path $LogFile -Value $line -Encoding UTF8
  Write-Host $line
}
function WhichAudit($tag) {
  # The auditor prints its completion line to the information stream, so finding the
  # newest matching file is the reliable way to learn the report path.
  & $auditScript -Keyword $Keyword -ReportDir $OutDir | Out-Null
  $f = @(Get-ChildItem (Join-Path $OutDir ("audit_{0}_*.txt" -f ($Keyword -replace '[^\w]', '_'))) | Sort-Object LastWriteTime -Descending) | Select-Object -First 1
  if (-not $f) { Log ("!! audit report for {0} not found" -f $tag); return '' }
  Log ("{0} report: {1}" -f $tag, $f.Name)
  return $f.FullName
}

# ---------- hit extraction ----------
function Get-Hits($reportPath) {
  $map = @{}
  if (-not $reportPath -or -not (Test-Path $reportPath)) { return $map }
  foreach ($l in (Get-Content -LiteralPath $reportPath)) {
    if ($l -notmatch '^  ([A-Z][A-Za-z\-]*)(.*)$') { continue }
    $tok = $Matches[1]; $rest = $Matches[2].Trim()
    if ($tok -eq 'NOTE') { continue }
    if ($rest -match '^\[none\]') { continue }
    if ($rest -match 'needs elevation|skipped -') { continue }   # access-limited note, not a hit
    $id = $tok + '|' + $rest.Substring(0, [Math]::Min(150, $rest.Length))
    if (-not $map.ContainsKey($id)) { $map[$id] = $rest }
  }
  return $map
}

# ---------- classification ----------
function Get-Severity($token, $text) {
  switch ($token) {
    { $_ -in 'RUN', 'RUN-SUBKEY', 'STARTUP', 'TASK', 'TASKCACHE', 'SVC', 'DRV' } { return 'CRITICAL' }
    { $_ -in 'EXTENSION', 'APPROVED', 'CLSID', 'APPX', 'DRIVER' } { return 'HIGH' }
    default {
      # registration leftovers outrank plain data directories
      if ($token -in 'UNINSTALL', 'PROGID', 'RegisteredApplications') { return 'MEDIUM' }
      if ($token -eq 'KEY' -and $text -match '\\Classes\\|App Paths|StartMenuInternet|Tracing') { return 'MEDIUM' }
      # A surviving program binary is not the same class of problem as a surviving log folder:
      # the next install can hit a locked/old exe, and AV vendors flag the leftover itself.
      if ($token -in 'DIR', 'FILE') {
        if ($text -match '\.(exe|dll|sys|msi)$' -and $text -notmatch '\\AppData\\|\\ProgramData\\|\\Users\\') { return 'HIGH' }
        if ($text -match 'Program Files|\\Windows\\|WindowsApps|System32') { return 'MEDIUM' }
      }
      return 'LOW'
    }
  }
}
function Get-Point($token, $text) {
  if ($text -match 'TaskCache') { return 'P05/P06(TaskCache)' }
  switch ($token) {
    'RUN'        { if ($text -match 'RunOnce') { 'P03' } else { 'P01' } }
    'RUN-SUBKEY' { 'P02' }
    'STARTUP'    { 'P04' }
    'TASK'       { 'P05/P06' }
    'SVC'        { 'P07' }
    'DRV'        { 'P07(driver)' }
    'KEY'        {
      if ($text -match 'App Paths') { 'P08' }
      elseif ($text -match 'Tracing') { 'P14' }
      elseif ($text -match '\\Classes\\') { 'P09/P10' }
      elseif ($text -match 'StartMenuInternet') { 'P11' }
      else { 'P12/other' }
    }
    { $_ -in 'DIR', 'FILE' } { if ($text -match 'Start Menu|Desktop') { 'P13' } else { 'P12' } }
    'PROGID'     { if ($text -match '\\Classes\\\.|File\.') { 'P09' } else { 'P10' } }
    'EXTENSION'  { 'P09(hijack)' }
    'RegisteredApplications' { 'P11' }
    'APPX'       { 'shell-ext(Appx)' }
    'APPROVED'   { 'shell-ext(COM)' }
    'CLSID'      { 'shell-ext(CLSID)' }
    'UNINSTALL'  { 'uninstall-entry' }
    'DRIVER'     { 'P07(driver-store)' }
    default      { '-' }
  }
}
function Get-Subject($text) {
  # The same object is often reported twice (a Classes key appears under REGISTRY and again
  # under PROTOCOLS). Merge on a normalised identity so one defect counts once.
  $s = $text.Trim()
  $s = $s -replace '\s+open=.*$', ''
  $s = $s -replace '\s+action=.*$', ''
  $s = $s -replace '\s+path=.*$', ''
  $s = ($s -split ' \| ')[0]
  if ($s -match '^(.*?)\s*=\s') { $s = $Matches[1] }
  $s = $s.Trim().TrimEnd('=')
  $s = $s -replace '^HKCU:', 'HKEY_CURRENT_USER'
  $s = $s -replace '^HKLM:', 'HKEY_LOCAL_MACHINE'
  return $s.Trim()
}
function Get-CommandPart($token, $text) {
  # Pull out the real executable. Order matters: a service line has State= before path=,
  # so taking the first '=' yields nonsense.
  if ($text -match 'action=(.+)$') { return $Matches[1].Trim() }
  if ($text -match 'path=(.+)$')   { return $Matches[1].Trim() }
  if ($text -match 'open=(.+)$')   { return $Matches[1].Trim() }
  if ($text -match '=\s*(\S.*)$')  { return $Matches[1].Trim() }
  if ($token -in 'STARTUP', 'FILE') { return $text.Trim() }
  return ''
}
function Test-TargetExists($cmdline) {
  if ([string]::IsNullOrWhiteSpace($cmdline)) { return 'unknown' }
  $c = [Environment]::ExpandEnvironmentVariables($cmdline.Trim())
  if ($c -match '(?i)^(.{1,260}?\.lnk)\s*$') {          # a shortcut: the target is what matters
    $lnk = $Matches[1]
    if (-not (Test-Path -LiteralPath $lnk)) { return 'missing' }
    try {
      $sh = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
      if ($sh.TargetPath) { return $(if (Test-Path -LiteralPath $sh.TargetPath) { 'ok' } else { 'missing' }) }
    } catch { }
    return 'unknown'
  }
  $exe = ''
  if ($c.StartsWith('"')) {
    $e = $c.IndexOf('"', 1); if ($e -gt 1) { $exe = $c.Substring(1, $e - 1) }
  } elseif (Test-Path -LiteralPath $c) {
    return 'ok'                                          # unquoted path that may contain spaces
  } else {
    $exe = ($c -split '\s+')[0]
  }
  if (-not $exe) { return 'unknown' }
  if ($exe -notmatch '[\\/]' -and $exe -notmatch '\.(exe|com)$') { return 'unknown' }
  if ($exe -notmatch '[\\/]') { return $(if (Get-Command $exe -ErrorAction SilentlyContinue) { 'ok' } else { 'missing' }) }
  return $(if (Test-Path -LiteralPath $exe) { 'ok' } else { 'missing' })
}

# ---------- uninstaller discovery ----------
function Find-Uninstaller() {
  $roots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
  )
  foreach ($r in $roots) {
    if (-not (Test-Path $r)) { continue }
    foreach ($k in @(Get-ChildItem $r)) {
      $ip = Get-ItemProperty $k.PSPath
      if ($ip.DisplayName -notmatch $Keyword -and $ip.Publisher -notmatch $Keyword) { continue }
      $obj = [pscustomobject]@{
        Name = $ip.DisplayName; ProductKey = $k.PSChildName
        Quiet = [string]$ip.QuietUninstallString; Loud = [string]$ip.UninstallString
      }
      Log ("found uninstall entry: '{0}' ({1})" -f $obj.Name, $obj.ProductKey)
      return $obj
    }
  }
  return $null
}
function Split-CmdLine($cmdline) {
  $cmdline = $cmdline.Trim()
  if ($cmdline.StartsWith('"')) {
    $end = $cmdline.IndexOf('"', 1)
    if ($end -gt 1) { return @{ Exe = $cmdline.Substring(1, $end - 1); Args = $cmdline.Substring($end + 1).Trim() } }
  }
  $parts = $cmdline -split '\s+', 2
  return @{ Exe = $parts[0]; Args = $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) }
}

# ---------- phases ----------
function Do-Baseline {
  Log "=== BASELINE (installed) ==="
  $r = WhichAudit 'baseline'
  if ($r) { Set-Content -Path $state -Value $r -Encoding UTF8 }
  Log ("baseline hits: {0}" -f (Get-Hits $r).Count)
}
function Do-Uninstall {
  Log "=== UNINSTALL (vendor's own uninstaller) ==="
  $target = $null
  if ($Uninstaller) { $target = @{ Exe = $Uninstaller; Args = ($SilentArgs -join ' ') } }
  else {
    $u = Find-Uninstaller
    if (-not $u) { Log "!! no uninstall entry matched the keyword; pass -Uninstaller <path>"; return }
    $cmd = if ($u.Quiet) { $u.Quiet }
           elseif ($SilentArgs.Count) { (($u.Loud -split '\s+', 2)[0]) + ' ' + ($SilentArgs -join ' ') }
           else { $u.Loud }
    if (-not $cmd) { Log "!! uninstall entry has no command; pass -Uninstaller"; return }
    $sp = Split-CmdLine $cmd
    if ($sp.Exe -match '(?i)msiexec' -and $u.ProductKey -match '^\{?[0-9A-Fa-f]{8}-') {
      $sp = @{ Exe = 'msiexec.exe'; Args = ('/x {0} /qb' -f $u.ProductKey) }
      Log ("MSI product detected -> msiexec /x {0} /qb" -f $u.ProductKey)
    }
    $target = $sp
  }
  Log ("command: {0} {1}" -f $target.Exe, $target.Args)
  if ($DryRun) { Log "DryRun: not executed"; return }
  if (-not (Test-Path -LiteralPath $target.Exe) -and -not (Get-Command $target.Exe -ErrorAction SilentlyContinue)) {
    Log ("!! uninstaller not found: {0}" -f $target.Exe); return
  }
  if (-not $Interactive -and $target.Args -notmatch '(?i)(/s\b|/verysilent|/qb|/quiet|--silent|--uninstall|-u\b|unattend)') {
    Log "!! no silent switch detected - the vendor UI will pop up. Pass -SilentArgs (e.g. '/VERYSILENT','/NORESTART' or '--uninstall','--silent')."
  }
  $p = $null
  try {
    # Never Start-Process -Wait: a vendor uninstaller that reaches for console input (set /p,
    # pause, a WinForms dialog) blocks forever and hangs the whole test with no output.
    if ($Interactive) { $p = Start-Process -FilePath $target.Exe -ArgumentList $target.Args -PassThru }
    else { $p = Start-Process -FilePath $target.Exe -ArgumentList $target.Args -PassThru -WindowStyle Hidden }
  } catch { Log ("!! launch failed: {0}" -f $_.Exception.Message); return }
  $done = $false
  try { $done = $p.WaitForExit($WaitSeconds * 1000) } catch { $done = $true }
  if (-not $done) {
    Log ("!! still running after {0}s - the uninstaller is almost certainly waiting for UI/console input." -f $WaitSeconds)
    Log "!! killing it now; the result below reflects a PARTIAL uninstall. Re-run with -SilentArgs, or -Interactive to drive it by hand."
    try { & taskkill /PID $p.Id /T /F 2>&1 | Out-Null } catch {}
    Start-Sleep -Seconds 2
  } else {
    Log ("uninstaller exit code: {0}" -f $(if ($null -ne $p) { $p.ExitCode } else { 'n/a' }))
  }
  Start-Sleep -Seconds 3      # many uninstallers return before their cleanup thread finishes
}
function Do-Verdict {
  Log "=== VERDICT ==="
  if (-not $BeforeReport) {
    if (Test-Path $state) { $BeforeReport = (Get-Content $state -Raw).Trim() }
    else { Log "!! no baseline recorded (run -Phase baseline first, or pass -BeforeReport)"; return }
  }
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $admin) { Log "note: not elevated - TaskCache / Appx hits unreadable, so residual counts are a LOWER bound" }
  Log "note: baseline and verdict must run at the SAME privilege level - otherwise a protected entry (TaskCache, ACL-locked data dir) that was never visible in the baseline looks 'removed', and vice versa"
  $after = WhichAudit 'post-uninstall'
  $b = Get-Hits $BeforeReport
  $a = Get-Hits $after

  $bSubj = @{}
  foreach ($id in $b.Keys) { $s = Get-Subject $b[$id]; if ($s) { $bSubj[$s] = $true } }

  $agg = @{}
  foreach ($id in ($a.Keys | Sort-Object)) {
    $tok = $id.Split('|')[0]; $txt = $a[$id]
    $subj = Get-Subject $txt
    if (-not $subj) { continue }
    $sev = Get-Severity $tok $txt
    if (-not $agg.ContainsKey($subj)) { $agg[$subj] = @{ sev = $sev; tok = $tok; txt = $txt; toks = @($tok) } }
    else {
      if ($agg[$subj].toks -notcontains $tok) { $agg[$subj].toks += $tok }
      if ($Rank[$sev] -gt $Rank[$agg[$subj].sev]) { $agg[$subj].sev = $sev; $agg[$subj].tok = $tok; $agg[$subj].txt = $txt }
    }
  }

  $real = @(); $newrows = @(); $allowN = 0; $dangling = 0
  # A leftover folder and the leftover files inside it are ONE defect, not six. Fold every path
  # into the deepest ancestor that is itself a leftover, then grade the group by its worst member.
  $group = @{}
  foreach ($subj in ($agg.Keys | Sort-Object)) {
    $anchor = $subj
    if ($subj -match '^[A-Za-z]:\\') {
      $cur = $subj.TrimEnd('\')
      while ($true) {
        $par = Split-Path $cur -Parent
        if (-not $par -or $par -eq $cur -or -not $agg.ContainsKey($par)) { break }
        $cur = $par
      }
      $anchor = $cur
    }
    if (-not $group.ContainsKey($anchor)) { $group[$anchor] = @() }
    $group[$anchor] += $subj
  }
  foreach ($anchor in ($group.Keys | Sort-Object)) {
    $members = $group[$anchor]
    $rep = $agg[$anchor]; $repDang = 'unknown'; $toks = @(); $kids = 0
    foreach ($m in $members) {
      $o = $agg[$m]; $txt = $o.txt; $tok = $o.tok
      $toks += $o.toks
      $dang = if ($tok -in 'RUN', 'RUN-SUBKEY', 'STARTUP', 'SVC', 'TASK', 'PROGID', 'EXTENSION', 'FILE') { Test-TargetExists (Get-CommandPart $tok $txt) } else { 'unknown' }
      if ($dang -eq 'missing') { $dangling++ }
      if ($Rank[$o.sev] -gt $Rank[$rep.sev]) { $rep = $o; $repDang = $dang }
      if ($m -ne $anchor) { $kids++ }
    }
    $tag = ($toks | Sort-Object -Unique) -join '+'
    $shown = if ($kids) { '{0}  (+{1} inside)' -f $anchor, $kids } else { $anchor }
    $disp = ("{0,-8} {1,-20} {2,-8} [{3}] {4}" -f $rep.sev, (Get-Point $rep.tok $rep.txt), $repDang, $tag,
             $shown.Substring(0, [Math]::Min(86, $shown.Length)) + $(if ($shown.Length -gt 86) { '...' } else { '' }))
    $isAllowed = $false
    foreach ($pat in $AllowResidue) {
      if ($anchor -match $pat) { $isAllowed = $true; break }
      $all = $true
      foreach ($m in $members) { if ($m -notmatch $pat) { $all = $false; break } }
      if ($all) { $isAllowed = $true; break }
    }
    if ($isAllowed) { $allowN++; $disp += '  [allowed]' }
    elseif (-not $bSubj.ContainsKey($anchor) -and -not ($members | Where-Object { $bSubj.ContainsKey($_) })) { $newrows += $disp }
    else { $real += $disp }
  }

  $bySev = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0 }
  foreach ($r in $real) { $k = ($r -split '\s+')[0]; if ($bySev.ContainsKey($k)) { $bySev[$k]++ } }
  $cleared = @($bSubj.Keys | Where-Object { -not $agg.ContainsKey($_) })

  Log ("baseline {0} objects -> after {1} groups ({2} raw hits) | removed {3} | leftover(defect) {4} | allowed {5} | new-during-uninstall {6}" -f `
      $bSubj.Count, $group.Count, $agg.Count, $cleared.Count, $real.Count, $allowN, $newrows.Count)
  Log ("dangling references (registered but target deleted): {0}" -f $dangling)
  if ($real.Count) {
    Log "--- defect list ---"
    $order = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3 }
    foreach ($r in ($real | Sort-Object { $order[($_ -split '\s+')[0]] })) { Log ("  " + $r) }
  } else { Log "no residual footprint beyond the allowed list" }
  if ($newrows.Count) {
    Log "--- written DURING uninstall (a clean uninstaller produces none) ---"
    foreach ($r in $newrows) { Log ("  " + $r) }
  }

  $verdict = if ($bySev.CRITICAL -or $bySev.HIGH) { 'FAIL' } elseif ($real.Count) { 'PASS-with-defects' } else { 'PASS' }
  $vfile = Join-Path $OutDir ("{0}_{1}.verdict.md" -f $safe, $stamp)
  $md = @()
  $md += "# Uninstaller self-test - $Keyword"
  $md += ""
  $md += "- verdict: **$verdict** (critical=$($bySev.CRITICAL) high=$($bySev.HIGH) medium=$($bySev.MEDIUM) low=$($bySev.LOW))"
  $md += "- dangling references: $dangling"
  $md += "- baseline objects $($bSubj.Count) / after uninstall $($agg.Count) / removed $($cleared.Count)"
  $md += "- elevated run: $admin$(if (-not $admin) { ' (TaskCache and Appx not covered - counts are a lower bound)' })"
  $md += "- reports: $(Split-Path $BeforeReport -Leaf) -> $(Split-Path $after -Leaf)"
  $md += ""
  $md += "## Defects"
  if ($real.Count) { $md += '```'; foreach ($r in $real) { $md += $r }; $md += '```' } else { $md += "- none" }
  if ($newrows.Count) { $md += ""; $md += "## Created during uninstall"; $md += '```'; foreach ($r in $newrows) { $md += $r }; $md += '```' }
  Set-Content -LiteralPath $vfile -Value ($md -join "`r`n") -Encoding UTF8
  Log ("verdict file: {0}" -f $vfile)
  Log ("VERDICT {0}" -f $verdict)
}

switch ($Phase) {
  'baseline'  { Do-Baseline }
  'uninstall' { Do-Uninstall }
  'verdict'   { Do-Verdict }
  'all' { Do-Baseline; Do-Uninstall; Do-Verdict }
}
Log ("END phase={0}" -f $Phase)
Log ("log: {0}" -f $LogFile)
