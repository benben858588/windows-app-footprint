<#
.SYNOPSIS
  Maps a visible window title to its owning process and executable path.
  Use this while a popup is still on screen: it is far more reliable than
  guessing from file names or search strings.
.EXAMPLE
  .\find_window_owner.ps1 -Title 'Untitled'
  .\find_window_owner.ps1 -Title 'Document1' -IncludeInvisible
#>
param(
  [Parameter(Mandatory = $true)][string]$Title,
  [switch]$IncludeInvisible
)

$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if (-not ('WinOwner' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public class WinOwner {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  public static List<string> Find(string pat, bool all) {
    var r = new List<string>();
    EnumWindows((h, l) => {
      if (!all && !IsWindowVisible(h)) return true;
      var sb = new StringBuilder(512); GetWindowText(h, sb, sb.Capacity);
      string t = sb.ToString();
      if (string.IsNullOrEmpty(t)) return true;
      if (t.IndexOf(pat, StringComparison.OrdinalIgnoreCase) < 0) return true;
      var cn = new StringBuilder(256); GetClassName(h, cn, cn.Capacity);
      uint pid; GetWindowThreadProcessId(h, out pid);
      string exe = "", company = "", product = "";
      try {
        var p = System.Diagnostics.Process.GetProcessById((int)pid);
        exe = p.MainModule != null ? p.MainModule.FileName : "";
        var v = p.MainModule != null ? p.MainModule.FileVersionInfo : null;
        if (v != null) { company = v.CompanyName; product = v.ProductName; }
      } catch { }
      r.Add("TITLE=[" + t + "]  HWND=" + h + "  PID=" + pid + "\n   EXE=" + exe + "\n   CLASS=" + cn + "\n   PRODUCT=" + product + "  COMPANY=" + company);
      return true;
    }, IntPtr.Zero);
    return r;
  }
}
'@
}

$res = [WinOwner]::Find($Title, [bool]$IncludeInvisible)
if (-not $res.Count) {
  Write-Host ("No live window matches '{0}'. The popup has already closed - fall back to:" -f $Title) -ForegroundColor Yellow
  Write-Host "  1. Get-ItemProperty on the three Uninstall hives, filter DisplayName/Publisher"
  Write-Host "  2. HKLM\SOFTWARE\*\CurrentVersion\App Paths  (name hints the exe)"
  Write-Host "  3. HKLM\SOFTWARE\WOW6432Node\Microsoft\Tracing\<exe>_RASAPI32 (proves it ran)"
  Write-Host "  4. Get-AuthenticodeSignature on candidate exes for the legal entity name"
  exit 0
}
foreach ($r in $res) { Write-Host $r -ForegroundColor Green }

# Sign the owning exe so the publisher is verifiable, not guessed.
foreach ($r in $res) {
  if ($r -match 'EXE=(\S+)') {
    $exe = $Matches[1]
    if (Test-Path -LiteralPath $exe) {
      $s = Get-AuthenticodeSignature $exe
      Write-Host ("   SIGNATURE: {0} | {1}" -f $s.Status, $s.SignerCertificate.Subject) -ForegroundColor Cyan
    }
  }
}
