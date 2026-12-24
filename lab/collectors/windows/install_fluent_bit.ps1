# Fluent Bit agent on DC01 (H-05). Owner: Hamza. Run inside the DC01 console, PowerShell as Administrator.
#
# Put in C:\TRIAD\ (data CD, lab/windows/README.md section 0.1): this script, fluent-bit.conf and the Fluent Bit
# Windows zip (fluent-bit-<version>-win64.zip from fluentbit.io; check its SHA256 against the download page).
#   .\install_fluent_bit.ps1                 # install or update, then verify
#   .\install_fluent_bit.ps1 -Verify         # checks only
# The ingest token is asked for (not shown) and set only in the service's own environment (registry
# HKLM\SYSTEM\CurrentControlSet\Services\fluent-bit, value Environment), so it is in no file and needs no reboot.
param(
    [string]$Zip = "",
    [switch]$Verify
)
$ErrorActionPreference = "Stop"
$Dir = "C:\TRIAD\fluent-bit"
$Service = "fluent-bit"
$Collector = "10.10.99.10"
$Port = 8090

function Test-Agent {
    $fail = $false
    "== service"
    $svc = Get-Service $Service -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq "Running") { "running, start type $($svc.StartType)" } else { "NOT running"; $fail = $true }
    "== token in the service environment"
    $envValue = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -ErrorAction SilentlyContinue).Environment
    if ($envValue -match "^INGEST_TOKEN=.+") { "set (not shown)" } else { "missing"; $fail = $true }
    "== Sysmon channel"
    if (Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue) { "present" } else { "missing: run lab\windows\04_sysmon_install.ps1"; $fail = $true }
    "== collector $Collector`:$Port"
    if (Test-NetConnection $Collector -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue) { "open" } else { "closed: OPNsense LAN rule, lab_link.ps1 -Apply or blue-api down"; $fail = $true }
    "== last agent log lines"
    if (Test-Path "$Dir\fluent-bit.log") { Get-Content "$Dir\fluent-bit.log" -Tail 8 }
    "== P1 (SRS M05-02): CPU seconds and RAM of the agent"
    Get-Process fluent-bit -ErrorAction SilentlyContinue | Select-Object Id, CPU, @{n = "RAM_MB"; e = { [math]::Round($_.WorkingSet64 / 1MB, 1) } }
    if ($fail) { "FAIL"; exit 1 } else { "PASS. On the services host /ingest/stats must show windows_security and sysmon growing." }
}

if ($Verify) { Test-Agent; return }

if ($env:COMPUTERNAME -ne "DC01") { throw "Run this inside DC01, not on $env:COMPUTERNAME (lab/windows/README.md 0.2)." }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run PowerShell as Administrator." }
if (-not (Test-Path "$PSScriptRoot\fluent-bit.conf")) { throw "fluent-bit.conf must be next to this script." }
if (-not $Zip) { $Zip = (Get-ChildItem "$PSScriptRoot\fluent-bit-*-win64.zip" | Sort-Object Name | Select-Object -Last 1).FullName }
if (-not $Zip -or -not (Test-Path $Zip)) { throw "Fluent Bit zip not found next to this script (or give -Zip)." }
"zip: $Zip  SHA256: $((Get-FileHash $Zip -Algorithm SHA256).Hash)  (compare with the download page)"

$existing = Get-Service $Service -ErrorAction SilentlyContinue
if ($existing) { Stop-Service $Service -Force }

# The zip has one top folder (fluent-bit-<version>-win64); its contents go to C:\TRIAD\fluent-bit.
$tmp = Join-Path $env:TEMP "fluent-bit-unzip"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive $Zip -DestinationPath $tmp
$top = Get-ChildItem $tmp -Directory | Select-Object -First 1
New-Item -ItemType Directory -Force $Dir | Out-Null
Copy-Item "$($top.FullName)\*" $Dir -Recurse -Force
Remove-Item $tmp -Recurse -Force
Copy-Item "$PSScriptRoot\fluent-bit.conf" "$Dir\fluent-bit.conf" -Force
$exe = "$Dir\bin\fluent-bit.exe"
& $exe -c "$Dir\fluent-bit.conf" --dry-run | Out-Null
if ($LASTEXITCODE -ne 0) { throw "config check failed: $exe -c $Dir\fluent-bit.conf --dry-run" }

if (-not $existing) {
    New-Service -Name $Service -BinaryPathName "`"$exe`" -c `"$Dir\fluent-bit.conf`"" -StartupType Automatic `
        -DisplayName "Fluent Bit (TRIAD agent)" | Out-Null
}
# Restart after 5 s if it stops by itself (H-08); a Stop-Service (test L9) is not restarted.
sc.exe failure $Service reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

$secure = Read-Host "INGEST_TOKEN (from the services host's .env, not shown)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    if (-not $token) { throw "empty token" }
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -Type MultiString -Value @("INGEST_TOKEN=$token")
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    Remove-Variable token -ErrorAction SilentlyContinue
}

Start-Service $Service
Start-Sleep 10
Test-Agent
