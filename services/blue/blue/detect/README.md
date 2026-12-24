# blue/detect — detection record and run stamping (O-03, O-06)

Owner: Omar. Status: **design, not built yet**. Written so G-12 (Purple run) can be built against it now.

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
| `severity` | text | `low`, `medium`, `high` or `critical`, same values as the incident contract: rule severity weighted by the asset's tier (O-03) |
| `confidence` | numeric | Rule's fixed confidence, or the ML score |
| `evidence_event_ids` | text[] | `blue.events.event_id` values |
| `first_event_at`, `last_event_at` | timestamptz | Time span of the evidence events |
| `explanation` | jsonb | Same shape as the incident `explanation` (O-05, `blue/gate/explanation.py`) |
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

## Run markers (lab runs from Kali carry no run ID)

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
