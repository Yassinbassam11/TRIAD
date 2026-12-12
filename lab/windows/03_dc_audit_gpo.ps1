<#
.SYNOPSIS
  H-03 (Windows part) step 3 (run on DC01 as HORUSMART\Administrator): audit policy for the events Blue relies on.

  Part A (scripted): GPO "TRIAD-Audit" linked to the domain root with
    - "Force audit policy subcategory settings" (so advanced audit wins over legacy categories)
    - process-creation command line in event 4688
    - bigger Security log (256 MB) so a demo run is not overwritten
  Part B (scripted, immediate): the same advanced audit subcategories applied with auditpol on this DC.
  Part C (manual, 3 minutes, once): put the same subcategories into the GPO in GPMC so the client
    receives them too. See README.md "Part C". (Writing advanced audit into a GPO from PowerShell
    means hand-editing audit.csv in SYSVOL; the GUI is safer and is what you will screenshot.)
#>
[CmdletBinding()]
param([string]$GpoName = 'TRIAD-Audit', [string]$DomainDN = 'DC=horusmart,DC=lab')
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy

# ---- Part A: GPO with registry-based settings -----------------------------
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $GpoName -Comment 'TRIAD H-03 audit policy for Blue detection' }
if (-not ((Get-GPInheritance -Target $DomainDN).GpoLinks.DisplayName -contains $GpoName)) {
  New-GPLink -Name $GpoName -Target $DomainDN -LinkEnabled Yes | Out-Null
}
Set-GPRegistryValue -Name $GpoName -Key 'HKLM\System\CurrentControlSet\Control\Lsa' `
  -ValueName 'SCENoApplyLegacyAuditPolicy' -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $GpoName -Key 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
  -ValueName 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $GpoName -Key 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Security' `
  -ValueName 'MaxSize' -Type DWord -Value 262144 | Out-Null   # KB = 256 MB
Write-Host "GPO '$GpoName' configured and linked to $DomainDN"

# ---- Part B: advanced audit subcategories on this DC now -------------------
# Subcategory -> events Blue uses (see docs/lab/EVENT_SOURCES.md)
$sub = [ordered]@{
  'Kerberos Service Ticket Operations' = '4769 (Kerberoasting)'
  'Kerberos Authentication Service'    = '4768, 4771 (spraying via Kerberos)'
  'Credential Validation'              = '4776 (spraying via NTLM)'
  'Logon'                              = '4624, 4625'
  'Special Logon'                      = '4672'
  'User Account Management'            = '4720, 4722, 4725, 4738 (and SOAR disable_account check)'
  'Security Group Management'          = '4728, 4732'
  'Process Creation'                   = '4688 (+ command line)'
}
foreach ($name in $sub.Keys) {
  & auditpol /set /subcategory:"$name" /success:enable /failure:enable | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol failed for '$name' (non-English Windows? use the GUID form)" }
  else { Write-Host ("audit on: {0,-36} -> {1}" -f $name, $sub[$name]) }
}
gpupdate /force | Out-Null
Write-Host "`nNow do Part C in GPMC (README.md), then run 06_verify.ps1."
