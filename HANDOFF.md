# HANDOFF: Hamza's lab work (CNC 411)

**Last update:** 26 Dec 2026, 23:35 (Cairo time). Written by the Claude session on Hamza's laptop. If something here is older than what Hamza says now, believe Hamza.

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
**Defense: Sunday 27 Dec.** New rules (professor's announcement, 26 Dec evening): two parts of 20 minutes each. Part 1: presentation and demo with the professor. Part 2: code exam with the TAs. All slots moved, so reopen the booking sheet and check the team's new time. Every student is asked about all three courses.

- Study sheet (on Hamza's laptop, not in the repo): `E:\hatabaProjects\triad-work\study\defense-night.html`
- Demo, Hamza PS, folder `E:\hatabaProjects\triad-work\scripts`: `demo_ai.ps1` (70 to 95 s, wait for READY), then `demo_ai.ps1 -Attack` (type `yes`). Start it at least 20 minutes before the slot. Without AI: `demo_loop.ps1`.
- PR 270 (Red refuses a stale or broken asset list) waits for Yassin. `wt-h10` is on its branch `fix/full-loop-stale-assets`; the demo runs from there, so do not switch it before the defense.
- Live twists: `demo_twist.ps1 payload | scope | variants | stale | math | grc-down`. `math` takes the professor's numbers: `-Budget 100000 -Bia MTD,RTO,WRT,RPO,backup`. All tested on 26 Dec on a fresh start.
- **Stack change, tested 26 Dec 22:27 to 22:32:** the lab stack keeps its data (86 alerts, 30 incidents, 110 SOAR rows, same before and after). Loop to lab 149 s (on 10.10.99.10), lab to loop 144 s. Earlier the same evening it was 96 s and 67 s, so count 2.5 minutes. The loop copy starts empty every time.
- **SLOT: 27 Dec, 09:40 to 10:00.** Agreed with Omar: ONE stack change. Omar there 08:10, cable 08:30, network and Windows attacks 08:40 (latest 08:55), live or recorded decided 09:10, no change after 09:30. Full plan on Hamza's laptop: `E:\hatabaProjects\triad-work\study\tomorrow.html`.
- **`ready.ps1`** (new, read-only, works offline): charger, Windows Update, memory, Docker, cable, lab devices, which stack runs, SOAR execute, active blocks. Run it at 08:10 and 09:25.
- **Windows may restart by itself between 04:00 and 10:00** (active hours are 10 to 4). Hamza should pause updates tonight: Settings, Windows Update, Pause updates. On battery the laptop sleeps after 3 minutes.
- Backup for the loop: `E:\hatabaProjects\attacks recording\Recording 2026-12-26 211354.mp4`, Hamza's run EXR-20261226-AI204, 2:20 minutes, checked in still pictures. Fallback without AI (`demo_loop.ps1`) tested 26 Dec 23:31: PASS.
- Order in the slot: morning alerts, approve `disable helpdesk01`, Linux live, `video_undo.ps1`, `demo_ai.ps1` while Yassin shows Red, `demo_ai.ps1 -Attack`, GRC dashboard.
- `set_execute.ps1 -On` at 08:34 (proposed instead of 09:25; the lab stack must be up), then `accept.ps1 -Only S1,S3` as the block and account test.
- **Undo both with `video_undo.ps1`.** `undo_blocks.ps1` takes back blocks only and leaves helpdesk01 disabled. Do it before the stack change: while the lab stack is off, nothing removes an expired block.
- **Old cards still pending in the lab console:** 4 x disable helpdesk01, 3 x block 10.10.30.50, 2 x block 10.10.20.50 (24 and 25 Dec). Approve only the card with `EXR-20261227-AD` in its incident ID. Nobody approves a `block_ip`.
- `demo_ai.ps1` already loads the AI (its last step before READY). The 144 s includes that, so no separate `--warm`.
- Red on an unseen target: Yassin, on Yassin's laptop (DVWA; not in `demo_menu.py`, separate scripts `unseen_target_dvwa_*.py`). GRC dashboard: Ahmed drives, Ganna narrates (`docs/grc/DEMO_419.md`). Not confirmed by them for tomorrow.
- PRs 260, 262, 265 and 266 are merged. PRs 268 (Ahmed) and 270 are open.
- Still open from the professor's list: mapping of requirements to lectures/labs, each Career Checkpoint, the three Classroom uploads.

## Done
- Lab session of 24 Dec: attack runs NET02, AD01, LNX01 (dry run) and LNX02 (real automatic block).
- Acceptance run: 14 PASS, 1 FAIL (S4), 1 SKIP (S2).
- Fixes for DC01 log lines, Linux log lines, DC01 answers and the S4 rollback check. The `blue-soar` image with the S4 fix runs on Hamza's laptop.
- **S4 PASS on 25 Dec, 17:23 UTC** (ACT-1b15e1123d0d, Wi-Fi on, containment test and not an attack run). S4 stays FAIL for 24 Dec.
- Results and a database dump are saved on Hamza's laptop.
- PR #211 is open (branch `docs/411-report-results`): fixes, evidence, report numbers, and H-03, H-05, H-06 to Completed. Ahmed asked for one change in the DC01 parser (a line break in a command could forge the user); fixed on 25 Dec, it waits for Ahmed's second look.
- The new `blue-normalizer` image with that fix is built on Hamza's laptop too. The build for this meeting is `40f84ab` plus the code of PR #211 in `blue-normalizer` and `blue-soar`.
- Do not pull `main` before the meeting: `grc-api` crash-loops in Docker on `main` (Ahmed is fixing it). The lab checkout is older; this crash was not seen there on 24 Dec.
- FortiGate-VM 7.4.14 has a valid licence (seen by Omar).

## Left
1. **Video** (section D), with P1 during its AD run. The slow spray was not run.
2. **FortiGate (H-04) and S2:** dropped. In the report S2 is SKIP. Do not show FortiGate as working.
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

### Video build (night of 25 Dec, final to Yassin before 02:00, submission 09:00)
- Script: `triad-work\scripts\build_411_video.py` (draft; `--final` makes `Team_TRIAD_CNC411_Demo.mp4`). Order and text are from Omar's message. Length 4:40.
- Ready: all of Hamza's shots, the result slides and the text (`evidence-local\video_2026-12-25\VOICE_OVER.md`).
- Omar's clips are in (`omar\raw`). Eight short clips to read from: `edit\parts`. Missing: 8 voice files (`voice\part1 ... part8`), then run the script with `--final`.
- Local branch `docs/411-lab-25dec-evidence` (worktree wt-h10): PR #243, open, tests pass: evidence note for LNX05, AD04, P1. Omar's report PR #239 needs it.
- B3 was run again at 20:56 UTC and refused (ACT-98060d0c24a0).

### Plan for the defense, 27 Dec (Hamza: no meeting before it, the cable goes in only at the defense)

- The real lab is NOT tested after 25 Dec. Do not promise a live lab attack. Order: loop demo first (no cable), saved lab runs, video; a live lab attack only if the cable check passes there.
- `scripts\demo_loop.ps1` (in triad-work): full loop on this laptop, empty database, about 47 s. Then `demo_loop.ps1 -Attack`: one run, waits for a typed `yes`. It wipes only the data of `triadloop`.
- `scripts\demo_lab.ps1`: lab stack, about 80 s. Uses 10.10.99.10 with the cable, else home mode on 127.0.0.1 with the saved runs.
- Tested 26 Dec: start of both and the switch both ways; run EXR-20261226-TEST01 on an empty database PASS, risk 4 -> 5 -> 4; answer `no` changes nothing (exit 3). A real `yes` typed by Hamza: not done yet.
- Home rehearsal of the lab steps without devices: L4, L5, S5, R1 PASS; S1, S3, S4 DRY (nothing sent). Files in `evidence-local\2026-12-26_home-rehearsal`, not in the repo.
- `SOAR_ALLOW_EXECUTE` is false: a live block in the lab needs Hamza to change it himself.
- Red now reads the assets from GRC (`webrun\web_run.py`): GET /api/v1/assets/profile with Red's key, Red's own order (`planner/targeting.py`), skips protected assets and addresses outside the allowlist. GRC down = no attack. Run EXR-20261226-TEST04 PASS (MTTD 5.5 s, MTTC 11.2 s, PoC 200 -> 403, risk 4 -> 5 -> 4). The attack type (login SQL injection) is still fixed in the script, the LLM planner is not used.
- **AI version, now in the repo and in PR #266:** `scripts/full_loop.py` (branch `docs/int-web-run-26dec`, worktree wt-h10). Red's AI planner chooses the attack, Blue's AI writes the brief. Start with `scripts\demo_ai.ps1`, then `demo_ai.ps1 -Attack`. Fallback without AI: `demo_loop.ps1`. Final run EXR-20261226-AI02 PASS.
- Keep wt-h10 on that branch until after the defense: `demo_ai.ps1` runs the script from there.
- Only one run at a time: after a run the patch blocks the next attack, so run `demo_ai.ps1` first for a clean start.
- Change of stack, measured without cable: loop to lab 96 s, lab to loop with AI 67 s. With 10.10.99.10 (cable) not measured.
- Meeting 27 Dec 08:30, Hamza agreed: cable, one Linux attack and its undo. At 09:30 decide live or recorded.
- Done: EXR-20261226-AI204, Hamza typed `yes`, PASS, in PR #266. Database copy in `evidence-local\2026-12-26_hamza-yes`. Still open: Yassin must be shown the Red part and merge #266 and #260; G-12 belongs to Ganna (`purple_run.py` not changed).
- Ganna agreed to use it for G-12 and reviews #266 (command, one run ID on five records, manual steps are in the evidence page). The status of G-12 is Ganna's to change. Last test run EXR-20261226-AI03 PASS; the shop is patched now, so run `demo_ai.ps1` before the next attack.
- Hamza decided: no meeting, the Red, Blue and GRC integration runs from the laptop alone. Omar's `full_loop_demo.py` is no longer needed.

### Integration run (26 Dec evening, Omar's request)
- Web run of 22 Dec repeated on `main` (`e7d0951`) on Hamza's laptop, no cable: EXR-20261226-WEB03 and WEB04, both PASS. The GRC trace of each run shows finding, incident and containment. The approver name was typed by the script, no person approved.
- Files: `triad-work\webrun` (script, output, pictures). Evidence is in PR #266 (open, Yassin merges).
- Its data is kept: volume `triadweb_pgdata` and a dump in `evidence-local\2026-12-26_webrun\triadweb.dump`. Do not delete them. The live trace of WEB03 now shows 4 -> 5 -> 4 -> 5, because the patch was removed after the run; the picture shows 4 -> 5 -> 4.
- Omar's `full_loop_demo.py` (Red reads the assets from GRC, a person types `yes`): waiting for the file. A clean copy is running for it, Compose project `triadloop`, only the shop as target. Read the script before it runs. Hamza types `yes` himself.
- `targets.py up` would download the crAPI images, which are not on this laptop. The clean copy does not need them.
- Never run `triadloop` and the lab stack `triad` together (ports 5432, 8002, 8003, 8090). Stop `triadloop` first, then `start_lab.ps1`.
- Before the live demo: start the targets early and send one harmless request. The first alert took 27 s, the second 4 s.
- Still open for the bonus: Red does not read asset profiles from GRC, and `purple_run.py` has no integrated mode (G-12, Ganna).

### Tasks (decided by Hamza, 25 Dec night)
- FortiGate (Omar's plan, 25 Dec 23:35): S2 is not done before the submission and nothing is re-wired. If Omar sends real CLI log lines before 01:00, test them with `parse_fortigate`; change the parser only if a real line fails. H-04 stays In Progress.
- Video voice: Arabic with English terms, text in `VOICE_OVER_AR.md`. The final build now measures the sound of each part.
- Merged on 26 Dec, checked on `main` at 04:20: #249 (final 411 PDF, 9 pages, no TODO), #258 (418 PDF, still shows one `[TODO: result]` on page 7), #252 (419 PDF), #256 (SRS and Canvas PDFs), #251, #255, #257, #259. No other PR was open.
- Yassin did the clean start (project `triadclean`): preflight 40 passed, 0 failed, 2 skipped; every container healthy, `red-api` exited 1 (known). Next: save the output as evidence, then H-09 and H-14 can be Completed (small PR, ask Hamza first).
- Video: final (3:53), accepted by Hamza and on Drive. On the laptop Hamza renamed it to `Hamza&Omar Blue Team Video .mp4`; the repo calls it `Team_TRIAD_CNC411_Demo.mp4`. Not checked: that Yassin can open the Drive link.
- Hamza's tasks on `main`: 10 of 14 completed, 85% (66 of 78 h). Yassin set H-13 back to In Review (#259, 03:39) and did not mention Omar's comment on #255 (03:18: Omar can explain the flow). PR #260 (open, not needed for the submission) sets it to Completed again with that link. H-09 and H-14 wait for the saved output of Yassin's second run. H-04 (FortiGate): Omar sends log lines; S2 after the defense.
- H-07 completed for OPNsense, AD and Linux. H-04 stays shared by Hamza and Omar; the team dropped S2 (not run).
- H-09 and H-14: only the clean start by another member is left. Yassin is the best choice (Omar's laptop cannot run Docker). `red-api` ends with exit 1 there: known, see REPORT_418 section 8.
- H-10: completed (#255, merged).

### Result of 25 Dec (checked in the database)
- Runs (UTC): AD01 17:45, AD02 17:48, NET01 17:57, AD03 18:07, AD04 18:12, LNX05 19:51 (no end marker: the block cut the runner off, as in LNX02).
- LNX05: automatic block of 10.10.30.50, MTTD 6.1 s, MTTC 3.7 s. AD04: disable helpdesk01 approved by a person (ACT-4f143dbd62fc).
- P1: 0.3% CPU, 13 MB RAM, during AD04. The other P1 file of that day (typed "cls") is not a result.
- AD01 and AD02: blocks of 10.10.30.50 were approved too; both rolled back. The old NET01 block of 24 Dec was approved at 19:25 and failed (OPNsense refused the connection), nothing was changed.
- Clean: no active block, both OPNsense lists empty, helpdesk01 enabled, execute = false.
- MTTC of the AD incidents (30 min to 2.4 h) is the waiting time of the recording. Do not use it as a result.
- Saved: `evidence-local\video_2026-12-25` (9 clips, 6 pictures, run list, incident JSON) and `evidence-local\2026-12-25_final\triad.dump` (20,751,622 bytes).
- Keep the lab as it is for the live demo: no clean-up of keys, clock or WinRM settings yet.

### D. Video (both Wi-Fi off)
Full sheet on Hamza's laptop: `E:\hatabaProjects\triad-work\lab-day\video.html`. The SOC page already runs the video version.

| # | Who | Do | Good result |
|---|---|---|---|
| 1 | Hamza PS | in `E:\hatabaProjects\TRIAD`: `.\.venv\Scripts\python.exe scripts\preflight.py --exercise`, then `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\set_execute.ps1 -On`, record, say GO | `0 failed`, `execute = true` |
| 2 | Omar | network attack | alert, explanation and brief shown. Approve nothing |
| 3 | both | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\accept.ps1 -Only P1` waits; Omar starts AD and runs the DC01 line; Hamza types the real line | P1 PASS, run ID written down |
| 4 | Hamza | approve ONLY `disable_account helpdesk01` of incident `INC-EXR-20261225-AD...` | confirmed on the device |
| 5 | Omar | Linux attack | the gate blocks 10.10.30.50 by itself, `contained` (ends after 30 min) |
| 6 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\demo_video.ps1 -Step A2`, then A3, A4, B3, B4. Not B1, not B4-Rollback | B3 `denied` |
| 7 | Hamza | 3 pictures: alert; approval or containment log; GRC console, Trace tab, Linux run ID | no secret visible |
| 8 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\video_undo.ps1 -List`, then `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\video_undo.ps1`, `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\check_soar_logins.ps1`, `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\set_execute.ps1 -Off` | all `rolled_back`, `GOOD ad 0 True`, `execute = false` |
| 9 | Hamza PS | `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\video_save.ps1`, then Wi-Fi on and "check" to Claude before Omar shuts down | files saved |

After the video: `powershell -ExecutionPolicy Bypass -File E:\hatabaProjects\triad-work\scripts\start_video.ps1 -Back`.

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
