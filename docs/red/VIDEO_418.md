# CNC 418 demo video: shot list and script (Y-13, 3 to 5 minutes)

Plan for the narrated video, on the four required parts of the handout (418-V1 to 418-V4) and the table in
[DELIVERABLES.md](../DELIVERABLES.md) section 3. It only uses commands and files that exist on `main`. Where a
step is **not proven yet**, it is marked and you should not show it as working (see "Do not claim").

Record on Yassin's laptop with the lab up. Use a fresh run ID and a terminal font that is readable at 720p.

## Before recording (5 minutes, off camera)

```bash
docker compose --profile targets up -d          # Juice Shop, crAPI, MailHog, chatbot, OOB listener, proxy
python scripts/lab/targets.py status            # expect 22/22 checks passed (evidence 2026-12-05)
make preflight                                  # lab isolation checks
docker compose up -d postgres grc-api           # for the GRC export in V4 (set RED_API_KEY and GRC keys in .env first)
```

## V1 (0:00 to 0:45): initialization, isolated lab, architecture, GRC asset context (418-V1)

| Show | Say |
|---|---|
| The architecture diagram from `docs/red/REPORT_418.md` section 2 (or `docs/ARCHITECTURE.md`) | "The AI proposes, deterministic code decides. The planner picks from lists built in code; an oracle decides if an attack worked." |
| `python scripts/lab/targets.py status` and `make preflight` output | "Everything runs in a local Docker lab. The targets network has no internet." |
| An asset profile dict (tier 1 crAPI, tier 3 low asset) and the planner's `planner_target_order` log line (run `pytest services/red/tests/test_planner.py -q -s -k target_order`) | "GRC gives each asset a criticality tier and Red tests tier 1 first." |

Limit to say or leave out: the profiles are passed to the planner by the caller. There is no live pull from the GRC
API inside the planner (report section 4-D).

## V2 (0:45 to 2:45): reasoning, adapting, a chain across two domains (418-V2)

| Show | Say |
|---|---|
| Run the chain with the export script (below) and the three step verdicts | "Step 1 mobile API: a forged `alg: none` token is accepted. Step 2 business logic: BOLA reads another user's vehicle. Step 3: an ordinary user reads the management endpoint." |
| The gating tests: `pytest services/red/tests/test_chain_leaked_token_bola_admin.py -q` | "Each step starts only if the previous step's oracle verified. If step 1 fails, steps 2 and 3 never run." |
| `net/adaptive.py` log lines from `pytest services/red/tests/test_adaptive.py -q -s` | "When a request gets a 403 or 429, the agent changes strategy: timing, then path case, then encoding. It does not repeat the same payload." |

```bash
PYTHONPATH=libs:services/red python services/red/scripts/export_chain_to_grc.py --run-id EXR-<today>-VIDEO1
```

Honest wording for the chain: the steps are linked by gating and a shared story, not by passing one token object
(report section 5). The WAF adaptation is shown as a unit-tested behaviour, not against a live WAF.

## V3 (2:45 to 3:45): anti-hallucination and the allowlist (418-V3)

| Show | Say |
|---|---|
| A negative control: `TRIAD_LAB=1 pytest services/red/tests/test_web_lab.py -m lab -s -k header_and_session` (Juice Shop: CORS, clickjacking, fixation come back "not verified") | "A header that is not vulnerable is not reported. The oracle checks the evidence, not the LLM's opinion." |
| The planner refusing an invented action: `pytest services/red/tests/test_planner.py -q -k outside_the_allowed_list` | "If the LLM asks for `delete_database`, it is refused and never run." |
| Scope demo from `docs/evidence/red/2026-12-10_y03-scope-blocked_EXR-20261210-CCD806.txt` (re-run the six requests: 8.8.8.8, 127.0.0.2, `2130706433`, ...) | "The allowlist is a constant in the code, never read from config or the LLM. Six out-of-scope requests: six blocked, none reached the network." |

## V4 (3:45 to 4:45): JSON and SARIF export to GRC and Blue (418-V4)

| Show | Say |
|---|---|
| The script's output: `accepted`, then re-run the same `--run-id`: `duplicate` | "The same finding id is a duplicate, never a second finding." |
| The SARIF with `codeFlows` (one location per chain step) in a viewer (`TODO(screenshot)`: save one) and the finding JSON checked against `contracts/schemas/finding.schema.json` | "A chain is not flattened: the SARIF has a code flow with one step per link." |
| GRC's response / the `grc` table row (do not print any key) | "Verified findings reach GRC with the run ID." |

## Closing (4:45 to 5:00)

One sentence of results (what was verified live: Juice Shop SQLi, SSRF, XSS, session hijack, BOLA, parameter
tampering, workflow bypass; crAPI weak JWT and the 3-step chain; chatbot prompt extraction) and one sentence of
limits (see below).

## Do not claim (not proven yet)

- Export to a **real Blue** service. Only GRC was proven live. Say "to GRC", and show Blue's contract example if you
  must, labelled as a mock.
- A live run against a **target a teammate modified**, and against a **WAF**.
- The planner running **all** engines. Its default registry has CORS, clickjacking and the chain.
- Red running as a **Docker service**. `red-api` is a one-shot job and the image has not been built yet.
- **Repeated-run tables** (true and false positives). Run `services/red/scripts/repeat_attacks.py` first; until its output is saved in `docs/evidence/red/`, they do not exist.

## Checklist before you press record

- [ ] `.env` set, no key visible on screen (never `cat .env`).
- [ ] Lab up, 22/22 checks, `make preflight` passes.
- [ ] One dry run of each command above; times add up to under 5:00.
- [ ] Every number you say is in `docs/evidence/red/` or the report.
- [ ] Narration in English (course language), each member able to explain what is on screen.
