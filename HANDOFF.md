# HANDOFF: Hamza's lab work (CNC 411)

**Last update:** 25 Dec 2026, 17:48 (Cairo time). Written by the Claude session on Hamza's laptop. If something here is older than what Hamza says now, believe Hamza.

## For the Claude that reads this
- You cannot reach the laptops, the lab or the database. Ask for a photo or the pasted output.
- Answer in simple Egyptian Arabic, one step at a time. Always say which machine and which window.
- Never ask for passwords, keys or `.env` values. Do not change code and do not merge anything.
- Never write a test as PASS from what a person hopes. Only from the script's output.

## Machines

| Name here | What it is |
|---|---|
| **Hamza PS** | PowerShell on Hamza's laptop (services host, 10.10.99.10). The line starts with `PS C:\` or `PS E:\` |
| **Hamza PS admin** | The same, opened with "Run as administrator" |
| **Omar** | Omar's laptop (EVE-NG and the attack-runner, 10.10.30.50) |
| **LNX-APP01** | Linux server console, 10.10.20.30, user `labadmin` |
| **FortiGate** | FortiGate console, 10.10.99.2 |

Others: OPNsense 10.10.99.1, DC01 10.10.20.10.

## Current goal
One meeting: repeat S4 (Linux isolation), connect the FortiGate, run S2, then record the video. The defense is on Tuesday and needs both laptops (Omar).

## Done
- Lab session of 24 Dec: attack runs NET02, AD01, LNX01 (dry run) and LNX02 (real automatic block).
- Acceptance run: 14 PASS, 1 FAIL (S4), 1 SKIP (S2).
- Fixes for DC01 log lines, Linux log lines, DC01 answers and the S4 rollback check. The new `blue-soar` image with the S4 fix is built on Hamza's laptop and not used in a run yet.
- Results and a database dump are saved on Hamza's laptop.
- PR #211 is open (branch `docs/411-report-results`): fixes, evidence, report numbers, and H-03, H-05, H-06 to Completed. Ahmed asked for one change in the DC01 parser (a line break in a command could forge the user); fixed on 25 Dec, it waits for Ahmed's second look.
- The new `blue-normalizer` image with that fix is built on Hamza's laptop too. The build for this meeting is `40f84ab` plus the code of PR #211 in `blue-normalizer` and `blue-soar`.
- Do not pull `main` before the meeting: `grc-api` crash-loops in Docker on `main` (Ahmed is fixing it). The lab checkout is older; this crash was not seen there on 24 Dec.
- FortiGate-VM 7.4.14 has a valid licence (seen by Omar).

## Left
1. **S4:** stays FAIL until it passes in the lab.
2. **FortiGate (H-04):** cabling, syslog, API key, then **S2**.
3. **Video (H-10).** Keep the approval requests of the AD01 run open for it. Do not approve them before.
4. **P1:** Fluent Bit CPU and RAM on DC01, measured *during* the AD run for the video. We only have the idle value (0.1% CPU, 12 MB).
5. **H-09 and H-14:** another member follows the clean-clone steps in `README.md` and sends the output.
6. **Clean-up at the end** (see below).

## Wi-Fi rule (Omar)
- **On** (Hamza's laptop): S4, FortiGate and S2. This is written in the evidence.
- **Off** (both laptops): `preflight.py --exercise` and every attack run, so also the AD run for the video.

## Next commands

### A. Before S4

| # | Machine | Do | Good result |
|---|---|---|---|
| 1 | Omar | start OPNsense, DC01 and LNX-APP01, cable in | all three run |
| 2 | LNX-APP01 | `sudo iptables -S` | three `ACCEPT` lines, no `TRIAD_ISOLATE` |
| 3 | Hamza | open Docker Desktop, wait until it is ready | "Engine running" |
| 4 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\start_lab.ps1` | green `READY` |
| 5 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\check_soar_logins.ps1` | `GOOD: SOAR can log in to both.` |

### B. S4

| # | Machine | Do | Good result |
|---|---|---|---|
| 1 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\set_execute.ps1 -On` | `execute = true` |
| 2 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\accept.ps1 -Only S4,R1` | S4 PASS and R1 PASS |
| 3 | Omar | during S4: ping or ssh 10.10.20.30 from the attack-runner | blocked, then works again |
| 4 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\set_execute.ps1 -Off` | `execute = false` |
| 5 | LNX-APP01 | `sudo iptables -S` again, photo for the evidence | no `TRIAD_ISOLATE` |

### C. FortiGate and S2
**Omar prepares this alone before the meeting.** Omar tests the virtual wire and the policies first, before moving any cable in EVE. If the trial licence refuses them: fallback, log only.
Omar also sends 10 to 20 log lines from the FortiGate CLI. They have no syslog header, so the real syslog is still checked in the meeting. Claude on Hamza's laptop tests them with `check_fortigate_lines.py`; it already reads made-up lines in that form.

Follow `docs/lab/LAB_TOPOLOGY.md` section 5 and `lab/fortigate/README.md`. Maximum one hour. If it does not work: log only, and say so in the report.

| # | Machine | Do | Good result |
|---|---|---|---|
| 1 | Omar | stop OPNsense and FortiGate, re-link as in section 5, start both | attack-runner pings 10.10.20.30 and the runner's `check` passes. Do not use 10.10.30.1: it never answers a ping |
| 2 | FortiGate | paste `1-base.cli`, `2-wire.cli`, `3-soar-api.cli` from `lab/fortigate/` | no error lines |
| 3 | FortiGate | `diagnose log test` | |
| 4 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\check_fortigate.ps1` | `GOOD`, all lines read |
| 5 | Hamza | type the API key into `.env` himself, never in a chat | |
| 6 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\check_soar_keys.ps1` | `GOOD` for fortigate |
| 7 | Hamza PS | `set_execute.ps1 -On`, then `accept.ps1 -Only S2,R1`, then `set_execute.ps1 -Off` (full form as in B) | S2 PASS and R1 PASS |

The FortiGate certificate is in `E:\hatabaProjects\lab-images\for-omar\certificates`. The copy on the USB stick is old.

### D. Video, after S2
Script and words: `docs/blue/DEMO_411_HAMZA.md` (branch `docs/411-report-results`).

| # | Machine | Do | Good result |
|---|---|---|---|
| 1 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\start_video.ps1` | green `READY (video version...)` |
| 2 | both | Wi-Fi off, VPN off | |
| 3 | Hamza PS, in `E:\hatabaProjects\TRIAD` | `.\.venv\Scripts\python.exe scripts\preflight.py --exercise` | `0 failed`, then Hamza says GO |
| 4a | Hamza PS | before the run: `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\accept.ps1 -Only P1`. It prints one line for DC01 and waits | the line is on the screen |
| 4b | Omar | start the AD run with a new run ID (AD02), and run that line on DC01 at once (60 s; the run takes about 2 min) | both markers, WIN-SPRAY-001, WIN-KERB-001 |
| 4c | Hamza PS | type the numbers that DC01 printed | P1 PASS |
| 5 | Hamza PS | `set_execute.ps1 -On` (full form as in B), only for the containment part. Every Approve is real now | `execute = true` |
| 6 | Hamza PS | one step at a time: `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\demo_video.ps1 -Step A2`, then A3, A4, B1, B3, B4, B4-Rollback | |
| 7 | Hamza PS | `undo_blocks.ps1`, then `set_execute.ps1 -Off`, then `start_video.ps1 -Back` | no active block, `execute = false` |
| 8 | both | watch the whole recording before taking the cable out | |

### E. See what is happening (read-only, any time)
Hamza PS:
`powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\lab_status.ps1`
Add `-Minutes 10` for a shorter time. `dead` must be 0.

### F. Clean-up, only after S4, S2 and the video are finished

| # | Machine | Do |
|---|---|---|
| 1 | Hamza PS | `set_execute.ps1 -Off` (full form as in B) |
| 2 | Hamza PS admin | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\dc01_token.ps1 -Restore` |
| 3 | Hamza PS admin | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\lab_clock.ps1 -Off` |
| 4 | Hamza PS, in `E:\hatabaProjects\TRIAD` | `docker compose --profile "*" stop` |
| 5 | Omar | remove the temporary ICMP rule, delete the certificate `.key` files from the USB stick |

Before Omar shuts anything down: Hamza goes online and writes "check" in the laptop chat.

## Known errors

| What you see | Why | What to do |
|---|---|---|
| S4 `rollback_failed`, `shell failed (2)` | old check, fixed in the new image | if it appears again: `sudo iptables -S` on LNX-APP01, photo, stop |
| LNX-APP01 is still isolated (`TRIAD_ISOLATE` in the list) | the rollback did not finish | on LNX-APP01, in this order: `sudo iptables -D INPUT -j TRIAD_ISOLATE`, `sudo iptables -D OUTPUT -j TRIAD_ISOLATE`, `sudo iptables -F TRIAD_ISOLATE`, `sudo iptables -X TRIAD_ISOLATE` |
| attack-runner reaches nothing | a block is still active | Hamza PS: `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\undo_blocks.ps1` |
| `docker compose stop` prints nothing and stops nothing | the services are in profiles | `docker compose --profile "*" stop` |
| `STOP: Docker is not running` | Docker Desktop is closed | open it, wait, run again |
| `STOP: the cable is not connected` | Ethernet is down | check the cable and Omar's laptop |
| `STOP: Windows holds port(s)` | Windows reserved them | Hamza PS admin: `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\free_ports_admin.ps1` |
| no answer to `ping 10.10.30.1` | OPNsense has no rule for it (Omar) | normal. Use `ping 10.10.20.30` |
| preflight says 8.8.8.8 is reachable | Wi-Fi is on | normal while Wi-Fi is on; it must be 0 failed before an exercise |
| DC01 "Access is denied" for SOAR | its account needs Read and Execute in the WinRM RootSDDL | done on 24 Dec, do not restore the old value |
| a new `.env` value has no effect | `restart` does not read `.env` again | run `check_soar_keys.ps1`, it recreates `blue-soar` |
| pasted lines fail with "does not exist" | they ran in the wrong order | paste one command at a time |
| an SSH session survives a block | OPNsense blocks new connections only | known limit, it is in the report |

## Copies of the scripts

The real files are in `E:\hatabaProjects\triad-work\scripts\` on Hamza's laptop.

### start_lab.ps1

```powershell
# Lab session: starts the TRIAD stack on the services host, without internet and without building.
# Plug the cable in first. -BindIp 127.0.0.1 is only for a test at home.
param([string]$BindIp = '10.10.99.10')
$repo = 'E:\hatabaProjects\TRIAD'
Set-Location $repo
$env:PLATFORM_BIND_IP = $BindIp
function Stop-Here($text) { Write-Host "STOP: $text" -ForegroundColor Red; exit 1 }

docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { Stop-Here 'Docker is not running. Open Docker Desktop, wait until it is ready, run this again.' }

if ($BindIp -ne '127.0.0.1') {
    if ((Get-NetAdapter -Name Ethernet).Status -ne 'Up') { Stop-Here 'the cable is not connected (Ethernet is down).' }
    if (-not (Get-NetIPAddress -IPAddress $BindIp -ErrorAction SilentlyContinue)) { Stop-Here "this laptop does not have $BindIp." }
}

# MISP and Wazuh start with Docker by themselves and take more than 3 GB of memory. Stopped, nothing deleted.
$other = @(docker ps --format '{{.Names}}' | Where-Object { $_ -match '^(misp-|siem-lab-wazuh)' })
if ($other.Count) { Write-Host "Stopping MISP/Wazuh ($($other.Count))..."; docker stop -t 40 $other | Out-Null }

$running = @(docker ps --format '{{.Names}}' | Where-Object { $_ -like 'triad-*' }).Count   # our own stack already holds the ports
$blocked = foreach ($p in 8002, 8003, 8090, 5514, 5515, 5516, 8650) {
    if ($running) { continue }
    $l = $null
    try { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($BindIp), $p); $l.Start() } catch { $p } finally { if ($l) { $l.Stop() } }
}
if ($blocked) { Stop-Here "Windows holds port(s) $($blocked -join ', '). Run E:\hatabaProjects\triad-work\scripts\free_ports_admin.ps1 as administrator, then this again." }

docker compose -f docker-compose.yml -f docker-compose.gpu.yml -f E:\hatabaProjects\triad-work\scripts\llm-lab.yml --profile blue --profile grc --profile llm up -d --pull never --no-build --wait
if ($LASTEXITCODE -ne 0) { Stop-Here 'the stack did not start. Read the lines above.' }

# Load both AI models now and keep them loaded, so the first alert gets its brief in seconds.
Write-Host 'Loading the AI models (up to 2 minutes)...'
$t = Get-Date
$warm = @'
import json, os, urllib.request as u
base = os.environ["LLM_BASE_URL"].rstrip("/")
def post(path, body):
    r = u.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(u.urlopen(r, timeout=280))
post("/embeddings", {"model": os.environ["EMBEDDING_MODEL"], "input": "warm up"})
post("/chat/completions", {"model": os.environ["LLM_MODEL_TRIAGE"], "max_tokens": 5, "messages": [{"role": "user", "content": "Say ok"}]})
print("models answered")
'@
$warm | docker exec -i triad-blue-triage-1 python -
if ($LASTEXITCODE -ne 0) { Write-Host 'The AI models did not answer. The lab works without them; alerts get the fallback brief.' -ForegroundColor Yellow }
else { Write-Host "AI ready after $([int]((Get-Date) - $t).TotalSeconds) s." -ForegroundColor Green }
Write-Host "READY. Console: http://${BindIp}:8650" -ForegroundColor Green
```

### set_execute.ps1

```powershell
# -On = SOAR really changes devices. -Off = dry run. Changes one line in .env and restarts only blue-soar.
param([switch]$On, [switch]$Off)
if ($On -eq $Off) { Write-Host 'Use -On or -Off.' -ForegroundColor Red; exit 1 }
Set-Location E:\hatabaProjects\TRIAD
$want = if ($On) { 'true' } else { 'false' }
$file = 'E:\hatabaProjects\TRIAD\.env'
$text = [IO.File]::ReadAllText($file)
$pattern = [regex]'(?m)^SOAR_ALLOW_EXECUTE=[^\r\n]*'
if ($pattern.Matches($text).Count -ne 1) { Write-Host 'STOP: SOAR_ALLOW_EXECUTE is not exactly once in .env.' -ForegroundColor Red; exit 1 }
[IO.File]::WriteAllText($file, $pattern.Replace($text, "SOAR_ALLOW_EXECUTE=$want"), (New-Object Text.UTF8Encoding($false)))
docker compose up -d --no-build --pull never --no-deps --force-recreate --wait blue-soar
if ($LASTEXITCODE -ne 0) { Write-Host 'STOP: blue-soar did not start.' -ForegroundColor Red; exit 1 }
$h = docker exec triad-blue-soar-1 python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8091/healthz').read().decode())" | ConvertFrom-Json
if ("$($h.execute_enabled)" -ne "$want") { Write-Host "STOP: blue-soar says execute = $($h.execute_enabled)." -ForegroundColor Red; exit 1 }
$color = if ($On) { 'Yellow' } else { 'Green' }
Write-Host "blue-soar: execute = $want. Adapters: $($h.adapters -join ', ')" -ForegroundColor $color
```

### accept.ps1

```powershell
# Runs the acceptance test and keeps a copy of every run. acceptance.py writes one file per day, so a second run
# (for example -Only S2) would replace the full result.
#   ... -File E:\hatabaProjects\triad-work\scripts\accept.ps1              all steps
#   ... -File E:\hatabaProjects\triad-work\scripts\accept.ps1 -Only S2,R1  some steps
param([string[]]$Only, [switch]$Rehearse)
Set-Location E:\hatabaProjects\TRIAD
$keep = 'E:\hatabaProjects\triad-work\evidence-local\lab-acceptance'
New-Item -ItemType Directory -Force $keep | Out-Null
$steps = ($Only -join ',') -replace '\s', ''
$arguments = @('scripts\lab\acceptance.py')
if ($Rehearse) { $arguments += '--rehearse' }
if ($steps) { $arguments += @('--only', $steps) }
$start = Get-Date
& .\.venv\Scripts\python.exe @arguments
$code = $LASTEXITCODE
$label = if ($steps) { $steps -replace ',', '-' } else { 'all' }
$new = @(Get-ChildItem docs\evidence\blue -Filter '*_lab-acceptance*' | Where-Object { $_.LastWriteTime -ge $start })
foreach ($f in $new) { Copy-Item $f.FullName (Join-Path $keep ("{0:HHmmss}_{1}_{2}" -f $start, $label, $f.Name)) }
if ($new.Count) { Write-Host "Copy kept in $keep" -ForegroundColor Green } else { Write-Host 'NO RESULT FILE was written.' -ForegroundColor Red }
exit $code
```

### lab_status.ps1

```powershell
# Read-only summary for the session, works offline.  -Minutes 30 = how far back to look.
param([int]$Minutes = 30)
function Ask([string]$title, [string]$sql) {
    Write-Host "`n== $title" -ForegroundColor Cyan
    $sql | docker exec -i triad-postgres-1 sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -P pager=off -P footer=off'
}
$t = "now() - interval '$Minutes minutes'"
$l = "to_char({0} at time zone 'Africa/Cairo', 'HH24:MI:SS')"
Ask 'Attack runs (each run needs run_start and run_end)' "select $($l -f 'timestamp_utc') as time, event->>'event_code' as marker, event->'labels'->>'exercise_run_id' as run_id from blue.events where event->>'event_code' in ('run_start','run_end') and timestamp_utc > $t order by timestamp_utc"
Ask 'Detections' "select $($l -f 'min(detected_at)') as first, exercise_run_id as run, rule_id as rule, asset_id as asset, entity, count(*) as n from blue.detections where detected_at > $t group by 2,3,4,5 order by min(detected_at)"
Ask 'Actions: auto, or waiting for a person (pending)' "select $($l -f 'created_at') as time, status, proposed_action as action, target, incident_id as incident, containment_status as result, action_id from blue.decisions where created_at > $t order by created_at"
Ask 'Blocks that are REALLY active now' "select c.action_id, c.kind, c.target, c.adapter from blue.soar_actions c where c.status = 'contained' and not exists (select 1 from blue.soar_actions x where x.action_id = c.action_id and x.step = 'rollback') and c.logged_at > now() - interval '12 hours' order by c.id"
Ask 'Log lines per source (dead must be 0)' "select r.source, count(*) as lines, count(d.raw_id) as dead, $($l -f 'max(r.received_at)') as last from blue.raw_events r left join blue.dead_letter d on d.raw_id = r.id where r.received_at > $t group by 1 order by 1"
$h = docker exec triad-blue-soar-1 python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8091/healthz').read().decode())"
Write-Host "`nSOAR: $h"
```
