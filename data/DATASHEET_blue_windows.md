# Datasheet: Blue time-window dataset (G-03)

Owner: Ganna. Built by `services/ml/ml/build_dataset.py`. **Status: template. No real numbers yet.**

## Purpose
Train and test Blue's anomaly detector (G-04, G-05; SRS M06-02). Not for any other use.

## Source
- Now: **synthetic rows only**, made by `services/ml/tests/synthetic.py` to test the code.
- Later: normalized events from the isolated lab (`blue.events`) and Omar's run list (`runs.jsonl`).
  Lab traffic only, no real or personal data. The files stay in `data/datasets/` (git-ignored).

## Build
PowerShell, from the repository root:

    $env:PYTHONPATH = "services/ml"
    python -m ml.build_dataset --runs data/datasets/runs.jsonl --events data/datasets/events.jsonl.gz --out data/datasets/

`events.jsonl` holds one normalized event per line. `--events` takes several files, `.jsonl` and `.jsonl.gz` mixed;
an event with the same `event_id` counts once. File names must differ. PowerShell does not expand `*`, so write:
`--events (Get-ChildItem data/datasets/events*.jsonl*).FullName`

## Rows and files
- One row is one 60 s window (no overlap) for one entity: `src_ip`, else `host_id`. Loopback counts as no IP.
- Events with source `other` (silence monitor) are excluded: they are pipeline health, not host activity.
- Events with source `web_proxy` are excluded: none of the 20 features measures HTTP. Web detection stays with the
  rules and ModSecurity (O-03).
- `train_features.csv`, `test_features.csv`: the columns of `FEATURE_COLUMNS` only.
- `train_labels.csv`, `test_labels.csv`: run, entity, window start, label, stage and technique, in the same order.
- Dropped windows: ambiguous, over two runs, within 30 s of a run, or outside every run. `stats.json` counts them,
  and lists the ambiguous ones per scenario and run.

## Labelling rule
Agreed with the run list owner (O-02).
- **Benign:** a window of a benign run. Windows outside every run are dropped: they have no `run_id` to split by.
- **Malicious:** a window of an attack run that overlaps a stage AND (the entity is an attacker IP, OR an event has an
  attacker IP as source or destination, OR an event has a `mitre_hint` equal to the stage technique or its parent).
- **Ambiguous:** every other window of an attack run, also between stages. Dropped, never labelled.
- The labels files name the matched stage and technique (the earliest if several match).
- `label_reason`: `ip` (attacker IP rule, even if a hint also matches), `hint` (only the `mitre_hint` rule), empty for
  benign. `stats.json` counts `ip` and `hint` per split. Because `hint` labels and `kerberos_rc4_ticket_count` read the
  same field, G-05 reports its leak-free number on the benign rows plus the `ip` rows only (`hint` rows left out).

**Label noise and limits:**
- Smaller than with the old rule (every window of a target host was malicious), but not zero: normal events in the
  same window as attack events share its label.
- A window that only partly overlaps a stage can be labelled by it.
- Attack activity with no attacker IP and no matching hint is dropped as ambiguous, so it is never scored.
- A hint more specific than the stage technique does not match: stages should name the sub-technique.
- The label and some features come from the same events (`mitre_hint`, and `kerberos_rc4_ticket_count` reads it), so
  scores on windows labelled by a hint can look better than real detection.
- `target_hosts` does not change a label.

## Class balance
No resampling. Training uses `class_weight="balanced"`.
Malicious ratio: train **TBD**, test **TBD**.

## Split
By run, never by window. Per scenario, attack and benign runs separately: order by `sha256("42:<run_id>")`,
30 % (rounded up) to test, at least one stays in train. A single run goes to train. Variant runs are always test.
Each scenario needs at least 2 attack runs that are not variants.

## Features
20 fixed columns (`FEATURE_COLUMNS` in `ml/features.py`). A feature may read only: event time, `host_id`, `action`,
`dst_ip`, `dst_port`, `user`, `dns_query` and `mitre_hint`. The normalizer sets `mitre_hint` from the raw event, not
from run labels. `kerberos_rc4_ticket_count` counts `kerberos_service_ticket` events with hint `T1558.003`.

## Leakage guard (DEP-02)
Features never read `labels`, `run_id`, `attack_stage`, `raw_log` or `src_ip`. `check_matrix` refuses any column
that is not in `FEATURE_COLUMNS`. Run ID, entity and label are only in the labels files.

## Known gaps
- ARP spoofing (T1557.002) has no events, so its windows are dropped as ambiguous and not counted as ML misses.
  A window with attacker-IP events during that stage is still malicious.
- Sysmon DNS events (ID 22) have no `dns_query` field yet: they are counted, but give no entropy or name length.
- NTLM checks (event 4776) are counted as neither success nor failure.
- Windows without events do not exist, so silence is not a row.
- The Isolation Forest cannot use a feature that has the same value in every benign train window (for example no
  setuid call at all): a change in only that feature does not raise its score.
- It also scores a value far above the benign maximum the same as the maximum. Check this in the unseen-variant
  test (G-05); do not assume that it flags large values.

## To fill after the real build
| Item | Value |
|---|---|
| Date and git commit | TBD |
| Runs per scenario (attack / benign / variant) | TBD |
| Windows per split (malicious / benign) | TBD |
| Dropped windows by reason | TBD |
| SHA-256 of the input files (from `stats.json`) | TBD |
