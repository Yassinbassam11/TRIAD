<#
.SYNOPSIS
  H-03 (Windows part) step 2 (run on DC01 as HORUSMART\Administrator): OUs, 10 synthetic users,
  the Kerberoasting target svc_sql (SPN + RC4), the spraying target helpdesk01,
  and the protected admin da_admin. Matches docs/lab/LAB_SETUP.md §5.

.NOTES
  Passwords are asked at runtime and never written to disk or git (.env rule).
  - svc_sql    : choose a WEAK password that is in a common wordlist (it must be crackable for the demo),
                 but still meets AD complexity, e.g. the "Season+Year+!" pattern.
  - helpdesk01 : a seasonal password (spraying target).
  - normal users and da_admin: strong, unique passwords.
  Safe to re-run: existing objects are skipped.
#>
[CmdletBinding()]
param(
  [string]$DomainDN  = 'DC=horusmart,DC=lab',
  [string]$UpnSuffix = 'horusmart.lab'
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# --- OUs ---------------------------------------------------------------
$root = "OU=HorusMart,$DomainDN"
foreach ($ou in @(
  @{Name='HorusMart';       Path=$DomainDN},
  @{Name='Staff';           Path=$root},
  @{Name='ServiceAccounts'; Path=$root},
  @{Name='Admins';          Path=$root},
  @{Name='Workstations';    Path=$root}
)) {
  $dn = "OU=$($ou.Name),$($ou.Path)"
  if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name $ou.Name -Path $ou.Path -ProtectedFromAccidentalDeletion $false
    Write-Host "OU created: $dn"
  }
}

function New-LabUser {
  param([string]$Sam,[string]$Given,[string]$Sur,[string]$Ou,[securestring]$Password,[string]$Desc)
  if (Get-ADUser -Filter "SamAccountName -eq '$Sam'" -ErrorAction SilentlyContinue) { Write-Host "skip $Sam (exists)"; return }
  try {
    New-ADUser -SamAccountName $Sam -Name "$Given $Sur" -GivenName $Given -Surname $Sur `
      -UserPrincipalName "$Sam@$UpnSuffix" -Path $Ou -AccountPassword $Password -Enabled $true `
      -PasswordNeverExpires $true -Description $Desc
  } catch {
    # A rejected password can leave a disabled account without a password behind. A re-run would then
    # "skip (exists)" it, so remove it here and stop, and the next run creates it cleanly.
    $left = Get-ADUser -Filter "SamAccountName -eq '$Sam'" -ErrorAction SilentlyContinue
    if ($left) { Remove-ADUser -Identity $left -Confirm:$false; Write-Warning "removed half-created account $Sam" }
    throw "Could not create $Sam (check the password: 7+ characters, 3 of upper/lower/digit/symbol, " +
      "no part of the account name). Fix it and run the script again. Error: $($_.Exception.Message)"
  }
  Write-Host "user created: $Sam"
}

# --- 10 normal users (synthetic names) -------------------------------------
$staffPwd = Read-Host -AsSecureString 'Password for the 10 normal staff users'
$staff = @(
  'nour.adel:Nour:Adel','karim.fathy:Karim:Fathy','salma.hany:Salma:Hany','youssef.samir:Youssef:Samir',
  'mariam.tarek:Mariam:Tarek','omar.lotfy:Omar:Lotfy','farida.nabil:Farida:Nabil','ali.mostafa:Ali:Mostafa',
  'hana.wael:Hana:Wael','ziad.kamal:Ziad:Kamal'
)
foreach ($s in $staff) {
  $sam,$g,$su = $s.Split(':')
  New-LabUser -Sam $sam -Given $g -Sur $su -Ou "OU=Staff,$root" -Password $staffPwd -Desc 'TRIAD synthetic staff user'
}

# --- Kerberoasting targets ------------------------------------------------
# Since the 2026 Kerberos hardening (CVE-2026-20833, KB5073381) a DC issues AES-only tickets for accounts
# WITHOUT an explicit msDS-SupportedEncryptionTypes. We set it explicitly to 0x1C = RC4 + AES128 + AES256:
#   - normal Windows clients still get AES tickets (0x12)  -> clean benign baseline
#   - an attack tool that asks for RC4 only gets RC4 (0x17) -> the downgrade is the detection signal
# svc_sql has a weak (crackable) password; svc_web / svc_backup are realistic decoys with strong passwords,
# so a real Kerberoasting run requests several SPNs, as it would in a company.
$svcPwd = Read-Host -AsSecureString 'WEAK wordlist password for svc_sql (the crackable Kerberoasting target)'
$decoyPwd = Read-Host -AsSecureString 'STRONG password for decoy service accounts svc_web and svc_backup'
$spnAccounts = @(
  @{Sam='svc_sql';    Spn='MSSQLSvc/lnx-app01.horusmart.lab:1433'; Pwd=$svcPwd;   Desc='TRIAD Kerberoasting target - weak password on purpose'},
  @{Sam='svc_web';    Spn='HTTP/shop.horusmart.lab';               Pwd=$decoyPwd; Desc='TRIAD service account (strong password)'},
  @{Sam='svc_backup'; Spn='CIFS/backup01.horusmart.lab';           Pwd=$decoyPwd; Desc='TRIAD service account (strong password)'}
)
foreach ($a in $spnAccounts) {
  New-LabUser -Sam $a.Sam -Given $a.Sam -Sur 'Service' -Ou "OU=ServiceAccounts,$root" -Password $a.Pwd -Desc $a.Desc
  $u = Get-ADUser -Identity $a.Sam -Properties ServicePrincipalNames
  if ($u.ServicePrincipalNames -notcontains $a.Spn) {      # re-run safe: AD rejects adding an existing value
    Set-ADUser -Identity $a.Sam -ServicePrincipalNames @{Add=$a.Spn}
  }
  Set-ADUser -Identity $a.Sam -Replace @{'msDS-SupportedEncryptionTypes'=0x1C}
}

# --- Spraying target -------------------------------------------------------
$hdPwd = Read-Host -AsSecureString 'Seasonal password for helpdesk01 (spraying target)'
New-LabUser -Sam 'helpdesk01' -Given 'Help' -Sur 'Desk' -Ou "OU=Staff,$root" -Password $hdPwd -Desc 'TRIAD spraying target - seasonal password on purpose'

# --- Protected admin (never-block list) ----------------------------------
$daPwd = Read-Host -AsSecureString 'Strong password for da_admin'
New-LabUser -Sam 'da_admin' -Given 'Domain' -Sur 'Admin' -Ou "OU=Admins,$root" -Password $daPwd -Desc 'TRIAD protected admin - NEVER disable (policy gate never-block list)'
Add-ADGroupMember -Identity 'Domain Admins' -Members 'da_admin' -ErrorAction SilentlyContinue

# --- Account lockout must stay OFF, or the spraying scenario locks users out --
$pol = Get-ADDefaultDomainPasswordPolicy
Write-Host "Lockout threshold = $($pol.LockoutThreshold) (expected 0 for the spraying scenario)"

Write-Host "`nDone. Check: Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalNames,msDS-SupportedEncryptionTypes"
