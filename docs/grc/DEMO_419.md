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
| 0:00–0:40 | Sign in as `c.owner`; show that the Red Operator cannot open this page | One console, four roles; every action goes to the audit log first | ✅ H-11 |
| 0:40–1:40 | **Assets and BIA** tab; switch budget medium → high | Rule 1 RTO + WRT ≤ MTD and rule 2 backup ≤ RPO are checked separately; the site is the cheapest that meets the RTO; over budget = CISO decision; the vague SLA is flagged | ✅ A-07; endpoint 🟡 #92; what-if 🟡 |
| 1:40–2:40 | **Risk register**; switch ISO 27005 / NIST 800-30 ↔ OCTAVE Allegro ↔ EBIOS RM ↔ CRAMM / MEHARI (adapted) | Same 8 scenarios, five methods, each shows its working; scales from Lecture 3 and the ANSSI guide; CRAMM and MEHARI use GRC's own scales and say so | 🟡 #75, #93 |
| 2:40–3:40 | Send Red's verified finding; refresh the register | RSK-MOBILE-API-001 inherent and residual 16 → 20; "What changed and why" names the finding | 🟡 #100 |
| 3:40–4:30 | Send Blue's incident (contained); refresh | Residual back to 16, inherent stays 20: blocked, not fixed. `open` or `failed_containment` would change nothing | 🟡 #100 |
| 4:30–5:30 | **Sign-off queue**: `r.owner` proposes *mitigate*, then `c.owner` approves with a rationale | No treatment without a CISO signature; nobody signs their own proposal; two audit lines per decision | 🟡 #86, #92; `r.owner` needs Hamza |
| 5:30–6:10 | **After-action review** for the Blue incident | MTTD/MTTC vs our tier targets, MTTR vs RTO and SLA; suggestions are rules, not a model; status draft | 🟡 #87, #92 |
| 5:30–6:10 (cont.) | …then the **Breach notice** tab for the same incident | GDPR and PDPL clocks, 72 h from detection each, a draft notice per law with its gaps for the DPO, who must be told and by when; say the PDPL source is an unofficial translation | 🟡 in review |
| 6:10–6:45 | **Trace** tab, the run ID the script printed (it changes with the date) | The whole run on one screen; each step says who concluded it: Red's proof is *verified*, a model's guess would say *AI conclusion (not checked)*, the containment and sign-off are *human decisions* | 🟡 #104, #105, #92 |
| 6:45–7:00 | Summary | The AI proposes, deterministic code and the CISO decide | — |

In the lab users pick their own identity, so this only demonstrates separation of duties.
Say this at the sign-off step.

Not in the live demo yet, add when built: the **Conflicts** tab (419-V2: needs the GDPR and PDPL extraction from a real model run, then a person marks one candidate as a conflict); regulation upload and the mapping view (**Regulations** tab) need a real model run to show real links (419-V1),
optimizer (419-V5), Policy-to-Proof for CTL-ACC-03 on the **Control proof** tab (A-12 step 3: propose, second CISO approves, then the proof status from Red's and Blue's events; add once the lab run exists), and the **Compliance drift** tab (the controls a verified finding puts in doubt, and the clauses to re-check).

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
- The CISO page has 11 tabs. They wrap onto two rows (PR #196); without #196 the last four (Regulations, Optimizer,
  Breach notice, Conflicts) are behind the scroll arrow on a narrow window.
- One *Blue incident ID* box above the tabs feeds After-action review and Breach notice, so type the ID once (PR #196).
  On the Trace tab, the button "Use the run of the incident above" fills the run ID from it. Without #196 each tab has
  its own box and the run ID is typed again.
- A tab shows new data after the next interaction or after pressing `r`. The Breach notice countdown refreshes itself every 30 s.
- The risk table is wide; the score columns are to the right of the first screen.
- The After-action review says "not yet" and "not measured" in words, with a caption (PR #196); without #196 it
  shows the raw `None` and `not_yet`. For an automatic block it shows MTTR as "not yet" with a note, because Blue's
  repair time is then only the timer of the block (PR #199, on main).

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

1. Merge order so all of this is on `main`: contract changes #72, #73, #76, #104 → #71, #75, #87 → #86 → #93 → #100 → #105; #87 → #92
   (stacked PRs need their base switched to `main` first).
2. Second CISO user `r.owner` in `console/roles.py`: it exists (used in the 2026-12-24 walk-through).
3. A BIA violation to show: the real register has none, so on the **Assets and BIA** tab switch *Data* to
   `what-if: bia_what_if (synthetic)`. Three assets fail (one rule 1, one rule 2, one both) and the page says it is not
   the register. Say so out loud. Switch back to *real register* afterwards. Open question 1 in [REPORT_419.md](REPORT_419.md).
4. One full rehearsal on the Docker lab, timed.
