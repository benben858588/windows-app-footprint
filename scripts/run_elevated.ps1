<#
.SYNOPSIS
  Pre-validates a PowerShell script, then launches it elevated and waits for its log.
  Use this instead of pasting long multi-line commands: an inline command that fails to
  parse wastes a UAC prompt and leaves no trace, which is exactly how a removal goes wrong.
.EXAMPLE
  .\run_elevated.ps1 -Script .\remove_software_elevated.ps1 -Marker 'done' -WaitSeconds 120
#>
param(
  [Parameter(Mandatory = $true)][string]$Script,
  [string[]]$Args = @(),
  [string]$Marker = 'done',
  # The child script decides its own log name; waiting must not assume one consumer.
  [string]$LogPattern = 'swremove_*.log',
  # Child scripts that write into a subfolder (swtest, swaudit) need this, otherwise the
  # waiter polls an empty folder, times out, and reports "no log appeared" for a run that
  # actually succeeded.
  [string]$LogDir = '',
  [int]$WaitSeconds = 120
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$full = (Resolve-Path $Script).Path

# A parse error aborts the whole file before its first line runs, so no log is ever written.
$tokens = $null; $errors = $null
[System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {
  Write-Host ("SYNTAX ERROR before launch - fix this, UAC was not triggered:") -ForegroundColor Red
  foreach ($e in $errors) { Write-Host ("  line {0} col {1}: {2}" -f $e.Extent.StartLineNumber, $e.Extent.StartColumnNumber, $e.Message) -ForegroundColor Red }
  exit 1
}
Write-Host "Syntax OK." -ForegroundColor Green

$hostExe = (Get-Command pwsh -ErrorAction SilentlyContinue).Source
if (-not $hostExe) { $hostExe = (Get-Command powershell).Source }

$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $full)) + $Args
Write-Host "Requesting elevation - click Yes on the UAC dialog." -ForegroundColor Yellow
Start-Process -FilePath $hostExe -ArgumentList $argList -Verb RunAs -WindowStyle Hidden

# Wait for the child script's own log to show completion.
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$seen = $null
$logRoot = if ($LogDir) { $LogDir } else { $env:TEMP }
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 5
  $candidate = @(Get-ChildItem (Join-Path $logRoot $LogPattern) -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
  if ($candidate.Count) {
    $seen = $candidate[0].FullName
    if ((Get-Content $seen -Raw) -match [regex]::Escape($Marker)) { break }
  }
}
if ($seen) { Write-Host ("`n--- child log: {0} ---" -f $seen) -ForegroundColor Cyan; Get-Content $seen }
else { Write-Host "No log appeared. Either UAC was cancelled, or the script never reached its first Set-Content." -ForegroundColor Red }
