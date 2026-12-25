# CNC 419 live demo: executive workflow, 5–7 min (A-11, 419-R4D)

Driver: Ahmed (CISO page). Narrator: Ganna. Clock: one teammate. Video version (3–5 min): [DELIVERABLES.md](../DELIVERABLES.md) §3.
Every step below is something the code does today. **Ready** means it ran in a test against the real GRC app.
On 2026-12-24 one person walked through most of the table once, with GRC and the console started by hand in plain
Python (no Docker, an in-memory audit log, no model). It has **not** been rehearsed on the Docker lab, and not timed.

## Before the panel arrives

```powershell
docker compose --profile grc up -d
```

- Console: `http://127.0.0.1:8501` (or `CONSOLE_PORT`). GRC API: `http://127.0.0.1:8003`.
- Start from a clean GRC database, so the live risk history is empty.
- Make fresh events right before the panel (next section). The contract examples are dated 2026-12-15, so using them
  as they are makes both breach clocks read "overdue". Use a real Red run instead if the lab is up.

## Script

| Time | Do (on the CISO page, user `c.owner`) | Say | Needs |
|---|---|---|---|
| 0:00–0:30 | Sign in as `c.owner`; show that the Red Operator cannot open this page | One console, four roles; every action goes to the audit log first | ✅ |
| 0:30–1:10 | **Assets and BIA** tab; switch *Data* to the what-if | Rule 1 RTO + WRT ≤ MTD and rule 2 backup ≤ RPO are checked separately; this copy is a what-if, not the register; the vague SLA is flagged | ✅ |
| 1:10–2:20 | **Regulations** tab, code `GDPR` (mapped beforehand, see below); open one link, then approve or reject it | The model only proposes: every quote is checked word for word, then the CISO reads the law and the control and decides. A rejected link stops counting | 🟡 #215, #218, #219 |
| 2:20–2:55 | **Risk register**; switch between the five methods | Same 8 scenarios, each method shows its working; CRAMM and MEHARI are our own adaptations | ✅ |
| 2:55–3:40 | Send Red's verified finding, then Blue's incident (contained); refresh after each | RSK-MOBILE-API-001 goes 16 → 20 and "What changed and why" names the finding; containment brings only the residual back: blocked, not fixed | ✅ |
| 3:40–4:10 | **Optimizer** tab: budget 100,000, then 200,000 EGP | At most one safeguard per risk, exact answer; every cost is a team assumption | 🟡 #216 |
| 4:10–4:55 | **Sign-off queue**: `r.owner` proposes *mitigate*, then `c.owner` approves with a rationale | No treatment without a CISO signature; nobody signs their own proposal | ✅ |
| 4:55–5:45 | **After-action review**, then **Breach notice** for the same incident | MTTD and MTTC against our targets; GDPR and PDPL clocks of 72 h and a draft notice each; the PDPL source is an unofficial translation | ✅ (#209 for the repair time) |
| 5:45–6:20 | **Trace** tab, the run ID the script printed | The whole run on one screen; each step says who concluded it | ✅ |
| 6:20–6:45 | Summary | The AI proposes; deterministic code and the CISO decide | — |

🟡 = in an open pull request: check it is merged before the rehearsal.

In the lab users pick their own identity, so this only demonstrates separation of duties.
Say this at the sign-off step.

Not in the live demo yet: the **Conflicts** tab (419-V2: needs both laws extracted by a real model, then a person marks one candidate as a conflict), Policy-to-Proof on the **Control proof** tab and the **Compliance drift** tab (add both once the lab run exists).

## Prepare the mapped regulation (the day before, not live)

The model is far too slow to run in front of the panel: on one laptop the GDPR extraction took about 3 hours and the
mapping about 7 hours (2026-12-24/25). Upload the law and start the mapping on the demo machine the day before, with
`GRC_DATABASE_URL` set so the run is kept (PR #219). There is no tool that imports a saved run into the database.
If there is no time for the whole law, use a shorter one and say which.

## Making and sending the events

`scripts/demo_events.py` copies the contract examples with every time moved forward (the incident is detected a few
minutes before you run it), new event IDs, today's date in the run, finding and incident IDs, and `residual_status`
set to `contained`. Both events are checked against the contract schemas first. It sends only to `localhost`,
`127.0.0.1`, `::1` or `grc-api`.

```powershell
python scripts/demo_events.py --out demo_events                  # writes finding.json and incident.json
python scripts/demo_events.py --send http://127.0.0.1:8003       # sends both; needs RED_API_KEY and BLUE_API_KEY in the env
```

It prints the run ID, the incident ID and `detected_at`. Type the run ID on the **Trace** tab and the incident ID on the
**After-action review** and **Breach notice** tabs (each tab has its own box). Run the script again to get new events
(`--status monitoring` or `failed_containment` for the injects below). To show the steps one at a time, make the files
with `--out` and send them yourself:

```powershell
$red  = @{ "X-TRIAD-Key" = $env:RED_API_KEY;  "Content-Type" = "application/json" }
$blue = @{ "X-TRIAD-Key" = $env:BLUE_API_KEY; "Content-Type" = "application/json" }
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8003/api/v1/findings -Headers $red -InFile demo_events/finding.json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8003/api/v1/incidents -Headers $blue -InFile demo_events/incident.json
```

Sending the same file twice returns `duplicate` and changes nothing: show this if the panel asks about replays.

## Things to know on the day (from the 2026-12-24 walk-through)

- Typing a page address in the browser starts a new session and resets the signed-in user. Pick the user in the
  sidebar, then click the page in the sidebar.
- The CISO page has 11 tabs; they wrap onto two rows.
- One *Blue incident ID* box above the tabs feeds After-action review and Breach notice, so type the ID once. On the
  Trace tab, the button "Use the run of the incident above" fills the run ID from it.
- A tab shows new data after the next interaction or after pressing `r`. The Breach notice countdown refreshes itself every 30 s.
- The risk table is wide; the score columns are to the right of the first screen.
- The After-action review says "not yet" and "not measured" in words, with a caption. For an IP block it shows MTTR as "not yet" with a note, because Blue's
  repair time is then only the timer of the block (PR #199 and #209).

## If the panel injects something

| Inject | What happens, and what to say |
|---|---|
| Resend the same finding | `duplicate`; risk unchanged (idempotent intake) |
| Send Blue's incident **before** Red's finding | Same result: residual back to the estimate. GRC compares when the attack was verified with when Blue contained it, not which message came first (Hamza's review on #100) |
| Ask for an AAR of an incident Blue has not finished | GRC answers "still open": no AAR until Blue reports an outcome (409) |
| Blue reports `failed_containment` | Residual stays high (SRS M10-04) |
| Stop GRC | Each tab says "GRC not reachable" instead of crashing; restart and the risk history comes back (events are replayed) |
| CISO signs own proposal | GRC refuses with 403, and the page shows why |
| Audit log offline | The console refuses to sign: an action that cannot be audited is not carried out |

## Open before rehearsal

1. Merge the open pull requests marked 🟡 above: #215, then #218 and #219; #216 and #209 at any time.
2. Second CISO user `r.owner` in `console/roles.py`: it exists (used in the 2026-12-24 walk-through).
3. A BIA violation to show: the real register has none, so on the **Assets and BIA** tab switch *Data* to
   `what-if: bia_what_if (synthetic)`. Three assets fail (one rule 1, one rule 2, one both) and the page says it is not
   the register. Say so out loud. Switch back to *real register* afterwards. Open question 1 in [REPORT_419.md](REPORT_419.md).
4. The mapped regulation is in the database (section above).
5. One full rehearsal on the Docker lab, timed.
