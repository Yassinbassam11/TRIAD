<#
.SYNOPSIS
  H-03 Windows check. Run on DC01 as HORUSMART\Administrator AFTER doing the two
  client actions below on WS01 (logged in as a normal staff user, e.g. HORUSMART\nour.adel):

    1) Failed domain logon (any ONE of these):
         net use \\DC01\IPC$ /user:HORUSMART\helpdesk01 WrongPassword1!      -> 4625 + 4776 on DC
         runas /user:HORUSMART\helpdesk01 cmd   (type a wrong password)     -> 4771 on DC
    2) Service ticket request (benign Kerberoasting step):
         klist get MSSQLSvc/lnx-app01.horusmart.lab:1433                     -> 4769 on DC (expect 0x12 = AES: a normal client)
    3) Any process start on WS01 or DC01 (e.g. notepad.exe)                 -> Sysmon Event ID 1

  Prints PASS/FAIL for each check. Screenshot the output for docs/evidence/.
#>
[CmdletBinding()]
param([int]$LastMinutes = 30)
$since = (Get-Date).AddMinutes(-$LastMinutes)
function Check($label, [scriptblock]$q) {
  $e = & $q
  if ($e) { Write-Host ("PASS  {0}  (latest {1:u})" -f $label, ($e | Select-Object -First 1).TimeCreated) -ForegroundColor Green }
  else    { Write-Host ("FAIL  {0}" -f $label) -ForegroundColor Red }
  $e
}

$failed = Check 'Failed domain logon -> 4625 or 4771 on DC' {
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4771; StartTime=$since} -ErrorAction SilentlyContinue }

$tgs = Check 'Service ticket request -> 4769 on DC' {
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=$since} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'svc_sql|MSSQLSvc' } }
if ($tgs) {
  $x = [xml]($tgs | Select-Object -First 1).ToXml()
  $enc = ($x.Event.EventData.Data | Where-Object Name -eq 'TicketEncryptionType').'#text'
  Write-Host "      TicketEncryptionType = $enc  (0x12 = AES from a normal client = benign. An attack tool asking for RC4 gets 0x17 = what WIN-KERB-001 detects)"
}

$null = Check 'Sysmon process creation -> Sysmon Event ID 1' {
  Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$since} -MaxEvents 1 -ErrorAction SilentlyContinue }

$null = Check 'Process creation with command line -> 4688' {
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -MaxEvents 1 -ErrorAction SilentlyContinue }

Write-Host "`nAudit policy now in effect on this machine:"
auditpol /get /category:"Account Logon","Logon/Logoff","Detailed Tracking" | Select-String 'Kerberos|Credential|Logon|Process Creation'
Write-Host "`nIf all PASS: snapshot DC01 and WS01 as 'clean-baseline' (LAB_SETUP.md rule 6)."
