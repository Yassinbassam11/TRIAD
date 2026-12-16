<#
.SYNOPSIS
  H-03 (Windows part) step 1 (run on the DC VM, as local Administrator): static IP, rename to DC01,
  install AD DS and promote a new forest horusmart.lab. The VM reboots twice.

.NOTES
  Run in two passes:
    Pass 1:  .\01_dc_prepare.ps1 -Stage Network     (sets IP, renames, reboots)
    Pass 2:  .\01_dc_prepare.ps1 -Stage Promote     (installs AD DS, promotes, reboots)
  The DSRM (Directory Services Restore Mode) password is asked at runtime and never stored.
  Values follow docs/lab/LAB_SETUP.md §4-5. Change them there first if the IP plan changes.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Network','Promote')][string]$Stage,
  [string]$IPAddress   = '10.10.20.10',
  [int]   $PrefixLength = 24,
  [string]$Gateway     = '10.10.20.1',
  [string]$DomainName  = 'horusmart.lab',
  [string]$NetbiosName = 'HORUSMART',
  [string]$ComputerName = 'DC01'
)
$ErrorActionPreference = 'Stop'

if ($Stage -eq 'Network') {
  # Use the first connected adapter (the VM should have ONE host-only adapter on lab-internal).
  $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
  if (-not $nic) { throw 'No connected network adapter found.' }
  Write-Host "Configuring $($nic.Name) -> $IPAddress/$PrefixLength gw $Gateway"
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -PrefixLength $PrefixLength -DefaultGateway $Gateway | Out-Null
  # The DC is its own DNS server after promotion; loopback first.
  Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @('127.0.0.1')
  Set-TimeZone -Id 'UTC'   # CONVENTIONS.md: UTC everywhere
  # DC01 is the lab time source (OPNsense ntpd, LNX-APP01 chrony). With the Windows default dispersion, ntpd
  # marks it "Not Considered" and never syncs (seen 14 Dec 2026), so announce the local clock as reliable.
  $w32 = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config'
  Set-ItemProperty $w32 -Name LocalClockDispersion -Value 0 -Type DWord
  w32tm /config /reliable:yes /update | Out-Null
  Restart-Service w32time
  if ($env:COMPUTERNAME -ne $ComputerName) {
    Rename-Computer -NewName $ComputerName -Force
    Write-Host 'Rebooting. Then run: .\01_dc_prepare.ps1 -Stage Promote'
    Restart-Computer -Force
  }
}

if ($Stage -eq 'Promote') {
  if ($env:COMPUTERNAME -ne $ComputerName) { throw "Computer name is $env:COMPUTERNAME, expected $ComputerName. Run -Stage Network first." }
  Install-WindowsFeature AD-Domain-Services, GPMC, RSAT-AD-PowerShell -IncludeManagementTools | Out-Null
  $dsrm = Read-Host -AsSecureString 'DSRM password (lab only, not stored anywhere)'
  Import-Module ADDSDeployment
  Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -InstallDns `
    -SafeModeAdministratorPassword $dsrm `
    -NoRebootOnCompletion:$false `
    -Force
  # Machine reboots automatically. After login as HORUSMART\Administrator run 02_dc_populate.ps1.
}
