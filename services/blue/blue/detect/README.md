# blue/detect — detection record and run stamping (O-03, O-06)

Owner: Omar. Status: the rules, `blue.detections` and run stamping are built (O-03). Incidents: `blue/incidents` (O-06).

## How it works

`blue.events` -> `worker.py` (compose service `blue-detector`) -> `engine.py` with `rules/*.yml` -> `blue.detections`.

| Rule | Technique | Fires when | Confidence | Proposed action |
|---|---|---|---|---|
| `WIN-SPRAY-001` | T1110.003 | one address fails on 5 different accounts within 2 min | 0.85 | block the address |
| `WIN-KERB-001` | T1558.003 | one Kerberos service ticket with RC4 | 0.85 | disable the account |
| `WIN-CHAIN-001` | T1558.003 | the two above, same address, within 30 min | 0.95 | - |
| `LNX-SUDO-001` | T1548.003 | sudo starts a shell through find, awk, tar, ... | 0.90 | block the address |
| `LNX-CRON-001` | T1053.003 | a login user other than root changes a cron job or its script | 0.80 | block the address |
| `NET-ARP-001` | T1557.002 | the gateway sees an IP move to another MAC (needs #163) | 0.70 | - |
| `NET-DNS-001` | T1071.004 | 15 different names with a part of 30+ characters within 1 min | 0.85 | block the address |
| `NET-CHAIN-001` | T1071.004 | the two above, same /24 network, within 15 min | 0.90 | - |
| `WEB-WAF-001` | T1190 | the web firewall scored a request as an attack | 0.75 | - (virtual patch, O-07) |
| `R-SILENT-01` | T1562.006 | a log source went silent (H-08) | 0.50 | - |
| `R-HEALTH-01` | none | the whole pipeline is silent: a notice, not a detection | 0.50 | - |

The thresholds and confidences are first values, chosen from how the attacks work. They are to be tuned with G-05.

**Rule fields.** Sigma names where they exist (`title`, `level`, `detection`, `timeframe`, `falsepositives`):

- `detection`: all lines must match. Modifiers: `|re`, `|exists`, `|not`, `|label_len` (longest part of a DNS name).
- `group_by` + `threshold`: count `events`, or `distinct` values of a field, per group inside `timeframe` (seconds).
- `cooldown` (default 60 s): quiet time after a detection. It is short on purpose: the O-02 loop starts the next run 30 s
  after the last one. Several detections of one attack become one incident in O-06.
- `entity`: what the detection is about. `logon_ip` = the address of the user's last SSH logon, because sudo and audit
  lines have no address. This joins the logon with the host event.
- `response`: only a proposal, stored in `response_kind` / `response_target`. O-06 sends it to the gate (O-05).
- Severity = `level` weighted by the asset's tier (CONVENTIONS.md section 4). Unknown tier: `level` itself.

**Check with real runs** (writes nothing):

```bash
cd services/blue && PYTHONPATH=.:../../libs python -m blue.detect.replay events.jsonl --runs ../../data/datasets/runs.jsonl
```

Input: `scripts/lab/export_events.py` or the Windows export of `lab/windows/07_export_events.ps1`.

**Known limits**

- `asset_id` is the host that logged the event. For ARP and DNS that is OPNsense, not the victim.
- The attack-runner's reset step uses the same sudo trick, so it can raise `LNX-SUDO-001` and `LNX-CRON-001` after a
  run has ended, also after a benign Linux run. These are outside the run's start and end times.
- A slow spray (under 5 accounts in 2 minutes) or a tunnel with short names is missed. That is what the ML model is for.

## `blue.detections`: one row per detection (the "alert record")

| Column | Type | Meaning |
|---|---|---|
| `detection_id` | text, primary key | `DET-<12 hex>` |
| `detected_at` | timestamptz | When Blue raised it (UTC). MTTD = `detected_at` − first attack event |
| `method` | text | `rule` (O-03) or `ml` (G-04 model) |
| `rule_id` | text | O-03 rule ID, e.g. `WIN-SPRAY-001`, `R-SILENT-01`; the model name for `ml` |
| `mitre_technique_id` | text | e.g. `T1110.003` |
| `entity` | text | What the detection is about: attacker IP, else host |
| `asset_id` | text, null | Victim asset from the GRC register |
| `severity` | text | `info`, `low`, `medium`, `high` or `critical`, same values as the incident contract: rule severity weighted by the asset's tier (O-03) |
| `confidence` | numeric | Rule's fixed confidence, or the ML score |
| `evidence_event_ids` | text[] | `blue.events.event_id` values |
| `first_event_at`, `last_event_at` | timestamptz | Time span of the evidence events |
| `explanation` | jsonb | Same shape as the incident `explanation` (O-05, `blue/gate/explanation.py`) |
| `asset_tier`, `stale_context` | int null, boolean | From the event; the gate needs both |
| `response_kind`, `response_target` | text, null | Action the rule proposes (`block_ip`, `disable_account`) and its target |
| `incident_id` | text, null | `INC-…` once the detection is grouped into an incident |
| `exercise_run_id` | text, null | Stamped from the run marker (below). Metadata only |

Incident IDs follow CONVENTIONS.md: `INC-<exercise_run_id>-<nn>`, e.g. `INC-EXR-20261219-NET01-01`.

## How G-12 follows a run

```
Red finding --exercise_run_id--> incident (INC-<run_id>-nn)
incident <--incident_id-- blue.detections            (the alert)
incident <--incident_id-- blue.soar_actions          (containment, H-07)
blue.soar_actions.reason starts with the gate's decision_id (DEC-…, O-05)
```

`blue.soar_actions` gets no `exercise_run_id` column: it is one join away through `incident_id`, and a second copy
could disagree with the incident.

## Run markers (lab runs carry no run ID)

Only web traffic carries `X-Exercise-Run-ID`. For lab runs, the O-02 runner sends one syslog line at the start and
the end of every run, attack and benign, to the collector (UDP 10.10.99.10:5514):

```
triad_run start EXR-20261219-NET01 2026-12-19T10:00:00.000Z
triad_run end EXR-20261219-NET01 2026-12-19T10:07:00.000Z
```

- The runner takes one timestamp and writes it into both the marker and `runs.jsonl`, so both use the same clock.
  Blue uses the time inside the line, not the arrival time.
- The normalizer stores it as `source: "other"`, `action: "run_marker"`, `event_code: "run_start"` / `"run_end"`.
  G-03 already drops `source: "other"`, so markers never become ML windows. Parsed by `normalize/network.py`
  (program `triad-runner` on port 5514, H-06).
- A detection whose `first_event_at` falls inside a started and not yet ended run gets that `exercise_run_id`.
- **Detection code never reads `exercise_run_id`** (same rule as DEP-02). It says which run is active, never which
  host is the attacker. Labels for the dataset come from `runs.jsonl` only, never from markers.

## Open question (Yassin, Ahmed)

The incident schema requires `exercise_run_id`. For a real alert with no run active, the proposal is a documented
placeholder `EXR-<date>-LIVE` (it fits the schema pattern, so no contract change). GRC must accept it; G-12 and the
MTTD metrics skip `LIVE`. Needs a line in CONVENTIONS.md if agreed.
