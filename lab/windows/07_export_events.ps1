<#
.SYNOPSIS
  Export recent Security + Sysmon events from this host to JSON Lines, so teammates can build parsers (H-06)
  and the dataset (G-03) without access to the VM. Run on DC01 and on WS01 after a test run.

.EXAMPLE
  .\07_export_events.ps1 -Label kerberoast-test1 -LastMinutes 15
  -> C:\TRIAD\export\DC01_kerberoast-test1_security.jsonl and ..._sysmon.jsonl
  Copy them to the repo under tests/fixtures/windows/ (synthetic lab data only, safe to commit).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Label,
  [int]$LastMinutes = 30,
  [string]$OutDir = 'C:\TRIAD\export',
  [int[]]$SecurityIds = @(4624,4625,4672,4688,4720,4722,4725,4728,4732,4738,4768,4769,4771,4776),
  [int[]]$SysmonIds   = @(1,3,22)
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$since = (Get-Date).AddMinutes(-$LastMinutes)

function Export-Log($logName, $ids, $suffix) {
  $file = Join-Path $OutDir ("{0}_{1}_{2}.jsonl" -f $env:COMPUTERNAME, $Label, $suffix)
  $events = Get-WinEvent -FilterHashtable @{LogName=$logName; Id=$ids; StartTime=$since} -ErrorAction SilentlyContinue
  $lines = foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $data = [ordered]@{}
    foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
    [ordered]@{
      '@timestamp' = $e.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
      channel      = $logName
      event_id     = $e.Id
      record_id    = $e.RecordId
      computer     = $e.MachineName
      data         = $data
    } | ConvertTo-Json -Compress -Depth 4
  }
  [IO.File]::WriteAllLines($file, [string[]]@($lines))   # UTF-8, no BOM, one event per line
  Write-Host ("{0,5} events -> {1}" -f @($lines).Count, $file)
}

Export-Log 'Security' $SecurityIds 'security'
Export-Log 'Microsoft-Windows-Sysmon/Operational' $SysmonIds 'sysmon'
