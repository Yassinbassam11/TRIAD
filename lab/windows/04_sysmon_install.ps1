<#
.SYNOPSIS
  H-03 (Windows part) step 4 (run on DC01 AND on WS01, as Administrator): install Sysmon with a community config.

.NOTES
  The lab VMs have NO internet (LAB_SETUP.md rule 1). Download on your host first, then copy into the VM
  (shared folder or a small ISO) as:
     C:\TRIAD\Sysmon64.exe        from https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
     C:\TRIAD\sysmonconfig.xml    sysmon-modular "sysmonconfig.xml" (https://github.com/olafhartong/sysmon-modular)
                                  or SwiftOnSecurity sysmonconfig-export.xml
  Record which config and version you used in docs/DECISIONS.md / the 411 report.
#>
[CmdletBinding()]
param([string]$Dir = 'C:\TRIAD', [string]$Config = 'sysmonconfig.xml')
$ErrorActionPreference = 'Stop'
$exe = Join-Path $Dir 'Sysmon64.exe'; $cfg = Join-Path $Dir $Config
foreach ($f in @($exe,$cfg)) { if (-not (Test-Path $f)) { throw "Missing $f - copy it into the VM first (see .NOTES)." } }

$svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if ($svc) {
  Write-Host 'Sysmon already installed - updating config only'
  & $exe -c $cfg
} else {
  & $exe -accepteula -i $cfg
}
Start-Sleep -Seconds 3
Get-Service Sysmon64 | Format-Table Name, Status
$evt = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
if ($evt) { Write-Host "OK: Sysmon log has events (latest ID $($evt.Id) at $($evt.TimeCreated))" }
else { Write-Warning 'No Sysmon events yet - open notepad.exe and re-check (expect Event ID 1).' }
