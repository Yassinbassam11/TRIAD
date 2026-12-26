# CNC 411 video: Hamza's parts (H-10)

The 411 video is at most 5:00 ([DELIVERABLES.md](../DELIVERABLES.md) §3). Hamza records two parts; Omar records the
three attacks with their explanations (0:40–2:40) and the closing; Ganna the evaluation (3:40–4:30).

| Part | Time | Covers |
|---|---|---|
| A. Topology and logs | 0:00–0:40 | 411-V1: multi-vendor / multi-OS topology, GRC profiles in enrichment |
| B. Containment and safety | 2:40–3:40 | 411-V3: automatic containment, approval, never-block denial |

Recording rules: synthetic HorusMart data only; no `.env`, tokens or passwords on screen (close the editor first); terminal font large enough to read at 1080p; nothing is typed live: every command
is a step of `scripts/lab/demo_411.ps1` (`-Step A2`, `A3`, `A4`, `B1`, `B3`, `B4`, `B4-Rollback`; `-DryRun` to rehearse).

## Before recording (checklist)

- [ ] Cable link up, L1–L8 of [LAB_LINK.md](../lab/LAB_LINK.md) passed the same day (🔬; built and tested on 20 Dec).
- [ ] Wi-Fi **off** on both laptops, services host clock synced to DC01 (start the Windows
      service `w32time` first, or `w32tm /resync` fails), so preflight shows no
      internet route and P7 within 2 s.
- [ ] `python scripts/preflight.py --exercise` all passed (shown in part A).
- [ ] `docker compose --profile grc --profile blue up -d --wait` (starts `blue-soar` too); console open on the SOC
      Analyst role.
- [ ] `lab/soar/secrets/` holds the SSH key, `known_hosts` and `lab-ca.pem`; for the recording only,
      `SOAR_ALLOW_EXECUTE=true` in `.env` (set it back to `false` afterwards).
- [ ] The LLM is loaded (one test question): the first answer after a start can take minutes, later ones 5 to 12 s.
- [ ] Attack-runner 10.10.30.50 (Omar's laptop) running `ping 10.10.20.30`, visible in a small window.
- [ ] `blue.soar_actions` empty for today (fresh run), so the table on screen shows only this run.

## Part A: topology and logs (0:00–0:40)

| Time | Show | Say (about 85 words) |
|---|---|---|
| 0:00–0:10 | EVE-NG topology: OPNsense, FortiGate, DC01, LNX-APP01; the attack-runner on Omar's laptop; the cable to the services host | "Our lab has two firewall vendors and two operating systems. EVE-NG runs only the network and the victims; every service runs from one docker-compose file." |
| 0:10–0:20 | `python scripts/preflight.py`: the PASS lines | "Before each exercise, preflight proves isolation: lab-only addresses, the hard-coded allowlist, and synchronised clocks." |
| 0:20–0:32 | `psql`: `SELECT source, count(*) FROM blue.events GROUP BY source` | "Fluent Bit ships every log unchanged; the normalizer turns each vendor's format into one schema, so one rule works on every vendor." |
| 0:32–0:40 | Same events with `asset_id`, `criticality_tier` | "Each event is enriched with GRC's asset profile: DC01 is tier 1, so it is handled with more care." |

## Part B: containment and safety (2:40–3:40)

| Time | Show | Say (about 130 words) |
|---|---|---|
| 2:40–2:55 | SOC page: an alert on a tier 3 target, the gate says "auto" and calls `blue-soar`; if the gate is not ready, terminal: `docker compose exec blue-soar python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by policy-gate --reason "R-..." --execute`; the attack-runner's ping stops | "Low impact on a low-tier asset: the gate blocks automatically, for 30 minutes only. The block runs in our own SOAR service, behind two locks." |
| 2:55–3:15 | SOC page: an alert on DC01 (tier 1), "approval required"; the explanation panel, then the AI brief under the alert; analyst clicks Approve; `disable_account` runs | "On a critical asset a human decides, and sees why: the rule, the evidence events and the confidence, never the confidence alone. The AI brief is advice; it cannot approve anything. The approval is written to the audit log before anything runs." |
| 3:15–3:30 | `block_ip 10.10.20.10 --execute` → `denied` | "Some things are never allowed: blocking the domain controller would hurt every user, so the guard refuses it in code." |
| 3:30–3:40 | `SELECT action_id, step, status, requested_by, reason FROM blue.soar_actions`; then `--rollback` and the ping returns | "Every step is logged, every change is verified, and every block can be rolled back." |

Depends on the gate (O-05, 🟡 #121), the rules (O-03, 🟡 #179) and the SOC page (O-08, 🟡 #176). They work together on
the services host (22 Dec); with a real device they are not tested yet. If they are not ready on recording day, record 2:40–2:55 and 3:15–3:40 from the terminal only (the `blue-soar` CLI
above) and say "approval" over the audit-log row instead of the button. If the FortiGate is not built by then, the
topology shot at 0:00 shows OPNsense as the only firewall and the second vendor comes from the Cisco ASA parser on
sample logs, said as such.

The final video is `Team_TRIAD_CNC411_Demo.mp4` (3:53, recorded 25 December 2026, finished 26 December): Arabic voice with
English terms and English text on every shot. It is not stored in the repo.
