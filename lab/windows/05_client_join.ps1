<#
.SYNOPSIS
  H-03 (Windows part) step 5 (run on the Windows 11 client VM as local Administrator):
  static IP 10.10.20.21, DNS = DC01, UTC, rename to WS01 and join horusmart.lab. Reboots.

.NOTES
  The join prompts for HORUSMART\Administrator credentials (not stored).
  After reboot, move WS01 into OU=Workstations on the DC:
     Get-ADComputer WS01 | Move-ADObject -TargetPath 'OU=Workstations,OU=HorusMart,DC=horusmart,DC=lab'
#>
[CmdletBinding()]
param(
  [string]$IPAddress = '10.10.20.21', [int]$PrefixLength = 24, [string]$Gateway = '10.10.20.1',
  [string]$DnsServer = '10.10.20.10', [string]$DomainName = 'horusmart.lab', [string]$ComputerName = 'WS01'
)
$ErrorActionPreference = 'Stop'
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) { throw 'No connected network adapter found.' }
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -PrefixLength $PrefixLength -DefaultGateway $Gateway | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @($DnsServer)
Set-TimeZone -Id 'UTC'

if (-not (Resolve-DnsName $DomainName -ErrorAction SilentlyContinue)) {
  throw "Cannot resolve $DomainName via $DnsServer. Is DC01 up and on the same host-only network?"
}
$cred = Get-Credential -Message "HORUSMART\Administrator to join $DomainName"
Add-Computer -DomainName $DomainName -NewName $ComputerName -Credential $cred -Restart -Force
