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

`events.jsonl` holds one normalized event per line.

## Rows and files
- One row is one 60 s window (no overlap) for one entity: `src_ip`, else `host_id`. Loopback counts as no IP.
- `train_features.csv`, `test_features.csv`: the columns of `FEATURE_COLUMNS` only.
- `train_labels.csv`, `test_labels.csv`: run, entity, window start, label, stage and technique, in the same order.
- Dropped windows: over two runs, within 30 s of a run, or outside every run. `stats.json` counts them.

## Labelling rule
A window is malicious when it overlaps an attack run and its entity is an attacker IP or a target host of that run.

**Label noise:**
- Normal activity on a target host during a run is labelled malicious.
- A window that only partly overlaps a run is still labelled by that run.
- Events on a target host grouped under its own IP are benign unless that IP is in `target_hosts`.
- Traffic that continues more than 30 s after a run ends is not labelled malicious.

## Class balance
No resampling. Training uses `class_weight="balanced"`.
Malicious ratio: train **TBD**, test **TBD**.

## Split
By run, never by window. Per scenario, attack and benign runs separately: order by `sha256("42:<run_id>")`,
30 % (rounded up) to test, at least one stays in train. A single run goes to train. Variant runs are always test.
Each scenario needs at least 2 attack runs that are not variants.

## Leakage guard (DEP-02)
Features never read `labels`, `run_id`, `attack_stage`, `raw_log` or `src_ip`. `check_matrix` refuses any column
that is not in `FEATURE_COLUMNS`. Run ID, entity and label are only in the labels files.

## Known gaps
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
