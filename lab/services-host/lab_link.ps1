<#
.SYNOPSIS
  Services host side of the EVE-NG lab link (H-03, H-05): docs/lab/LAB_LINK.md section 4.

.DESCRIPTION
  -Check   read-only: shows the address, routes and firewall rules of the lab adapter and what is missing.
  -Apply   sets 10.10.99.10/24 (no gateway, no DNS), routes to the lab segments via OPNsense 10.10.99.1, and
           inbound firewall rules for the collector ports. Needs an administrator PowerShell. Asks before each change.
  -Remove  undoes -Apply: back to DHCP, routes and firewall rules removed.

  Only the adapter given with -InterfaceAlias is touched. Wi-Fi, VPN and Docker adapters are never changed.

.EXAMPLE
  .\lab\services-host\lab_link.ps1 -Check
  .\lab\services-host\lab_link.ps1 -Apply -InterfaceAlias Ethernet
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Check')]
param(
  [Parameter(ParameterSetName = 'Check')][switch]$Check,
  [Parameter(ParameterSetName = 'Apply', Mandatory = $true)][switch]$Apply,
  [Parameter(ParameterSetName = 'Remove', Mandatory = $true)][switch]$Remove,
  [string]$InterfaceAlias = 'Ethernet'
)

$ErrorActionPreference = 'Stop'

# Lab address plan: docs/lab/LAB_SETUP.md section 4.
$Address = '10.10.99.10'
$Prefix = 24
$Gateway = '10.10.99.1'                                   # OPNsense OPT3
$LabRoutes = @('10.10.10.0/24', '10.10.20.0/24', '10.10.30.0/24')
$RuleName = 'TRIAD lab collector'
$RuleSources = '10.10.0.0/16'
$Ports = @(
  @{ Protocol = 'UDP'; Port = @('5514', '5515') },        # OPNsense, FortiGate syslog
  @{ Protocol = 'TCP'; Port = @('5514', '5515', '8090') } # syslog over TCP, Fluent Bit agents
)

function Test-Admin {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LabAdapter {
  $adapter = Get-NetAdapter -Name $InterfaceAlias -ErrorAction SilentlyContinue
  if (-not $adapter) {
    throw "No adapter named '$InterfaceAlias'. Run Get-NetAdapter and pass the wired one with -InterfaceAlias."
  }
  if ($adapter.MediaType -ne '802.3' -or $adapter.InterfaceDescription -match 'Virtual|VMware|Hyper-V|TAP|VPN') {
    throw "'$InterfaceAlias' ($($adapter.InterfaceDescription)) is not a physical wired adapter."
  }
  return $adapter
}

function Show-State {
  $adapter = Get-LabAdapter
  $ok = $true
  Write-Host "Adapter: $($adapter.Name) ($($adapter.InterfaceDescription)), status $($adapter.Status)"

  $ip = Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue
  $hasAddress = [bool]($ip | Where-Object { $_.IPAddress -eq $Address -and $_.PrefixLength -eq $Prefix })
  Write-Host ("{0,-5} address {1}/{2}: {3}" -f $(if ($hasAddress) { 'OK' } else { 'MISS' }), $Address, $Prefix,
    (($ip | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '))
  $ok = $ok -and $hasAddress

  $defaultRoute = Get-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
  Write-Host ("{0,-5} no default gateway on this adapter" -f $(if ($defaultRoute) { 'FAIL' } else { 'OK' }))
  $ok = $ok -and -not $defaultRoute

  foreach ($route in $LabRoutes) {
    $found = Get-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix $route -ErrorAction SilentlyContinue |
      Where-Object { $_.NextHop -eq $Gateway }
    Write-Host ("{0,-5} route {1} via {2}" -f $(if ($found) { 'OK' } else { 'MISS' }), $route, $Gateway)
    $ok = $ok -and [bool]$found
  }

  $rules = @(Get-NetFirewallRule -DisplayName "$RuleName*" -ErrorAction SilentlyContinue)
  Write-Host ("{0,-5} firewall rules '{1}': {2} of {3}" -f $(if ($rules.Count -eq $Ports.Count) { 'OK' } else { 'MISS' }),
    $RuleName, $rules.Count, $Ports.Count)
  $ok = $ok -and ($rules.Count -eq $Ports.Count)

  # Not changed by this script, but they must be off during an exercise (LAB_SETUP.md 10.8).
  Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne $InterfaceAlias -and
      ($_.MediaType -eq 'Native 802.11' -or $_.InterfaceDescription -match 'TAP|VPN|WireGuard') } |
    ForEach-Object { Write-Host ("WARN  '{0}' is up: turn it off before an exercise" -f $_.Name) }

  if ($adapter.Status -eq 'Up') {
    $reply = Test-Connection -ComputerName $Gateway -Count 1 -Quiet
    Write-Host ("{0,-5} ping OPNsense {1}" -f $(if ($reply) { 'OK' } else { 'FAIL' }), $Gateway)
  } else {
    Write-Host "SKIP  ping OPNsense $Gateway (cable not connected)"
  }
  if ($ok) { Write-Host "`nLab link settings are complete." } else { Write-Host "`nSome settings are missing: run -Apply." }
}

function Set-LabLink {
  $null = Get-LabAdapter
  if ($PSCmdlet.ShouldProcess($InterfaceAlias, "set $Address/$Prefix, no gateway, no DNS")) {
    Set-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Remove-NetIPAddress -Confirm:$false
    Get-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
      Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $Address -PrefixLength $Prefix | Out-Null
    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ResetServerAddresses
  }
  foreach ($route in $LabRoutes) {
    $exists = Get-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix $route -ErrorAction SilentlyContinue
    if (-not $exists -and $PSCmdlet.ShouldProcess($route, "add route via $Gateway")) {
      New-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix $route -NextHop $Gateway | Out-Null
    }
  }
  foreach ($entry in $Ports) {
    $name = "$RuleName $($entry.Protocol)"
    if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) -and
        $PSCmdlet.ShouldProcess($name, "allow inbound $($entry.Protocol) $($entry.Port -join ',') from $RuleSources")) {
      New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol $entry.Protocol `
        -LocalPort $entry.Port -RemoteAddress $RuleSources -InterfaceAlias $InterfaceAlias -Profile Any | Out-Null
    }
  }
}

function Remove-LabLink {
  $null = Get-LabAdapter
  foreach ($route in $LabRoutes) {
    $found = Get-NetRoute -InterfaceAlias $InterfaceAlias -DestinationPrefix $route -ErrorAction SilentlyContinue
    if ($found -and $PSCmdlet.ShouldProcess($route, 'remove route')) { $found | Remove-NetRoute -Confirm:$false }
  }
  Get-NetFirewallRule -DisplayName "$RuleName*" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($PSCmdlet.ShouldProcess($_.DisplayName, 'remove firewall rule')) { $_ | Remove-NetFirewallRule }
  }
  if ($PSCmdlet.ShouldProcess($InterfaceAlias, 'remove the lab address and go back to DHCP')) {
    Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -IPAddress $Address -ErrorAction SilentlyContinue |
      Remove-NetIPAddress -Confirm:$false
    Set-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -Dhcp Enabled
    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ResetServerAddresses
  }
}

if (($Apply -or $Remove) -and -not (Test-Admin)) {
  throw 'Run this from an administrator PowerShell (Start menu -> PowerShell -> Run as administrator).'
}
if ($Apply) { Set-LabLink; Show-State }
elseif ($Remove) { Remove-LabLink; Show-State }
else { Show-State }
