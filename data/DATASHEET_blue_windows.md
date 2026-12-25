# Datasheet: Blue time-window dataset (G-03)

Owner: Ganna. Built by `services/ml/ml/build_dataset.py`. **Status: built from the lab runs. Two items are still TBD (see the end).**

## Purpose
Train and test Blue's anomaly detector (G-04, G-05; SRS M06-02). Not for any other use.

## Source
- Runs: the O-02 lab runs in `tests/fixtures/lab_runs/` (`runs.jsonl` and one log file per run). 28 runs are listed; one
  has no log file. Lab traffic only, no real or personal data.
- Tests use synthetic rows from `services/ml/tests/synthetic.py`. They are not part of this dataset.

## Where the dataset is
On the owner's machine (Ganna) in `data/datasets/`. It is **not in git** (`.gitignore`).
The combined dataset is called **"all"** (`data/datasets/all`): the three scenario datasets (AD, Linux, network)
concatenated.

## Rebuild from the lab runs
PowerShell, from the repository root. There is one build per scenario, and each build used its own run list
(`runs_ad.jsonl`, `runs_linux.jsonl`, `runs_network.jsonl`, not in git). This makes such lists from `runs.jsonl`:

    New-Item -ItemType Directory -Force data/datasets | Out-Null
    foreach ($s in "ad", "linux", "network") {
        Get-Content tests/fixtures/lab_runs/runs.jsonl |
            Where-Object { $_.Trim() -and ($_ | ConvertFrom-Json).scenario -eq $s } |
            Set-Content -Encoding ascii "data/datasets/runs_$s.jsonl"
    }

Then build:

    $env:PYTHONPATH = "services/ml"
    $logs = "tests/fixtures/lab_runs/logs"
    python -m ml.build_dataset --runs data/datasets/runs_ad.jsonl --events (Get-ChildItem "$logs/*-AD*", "$logs/*-BAD*").FullName --out data/datasets/ad
    python -m ml.build_dataset --runs data/datasets/runs_linux.jsonl --events (Get-ChildItem "$logs/*-LNX*", "$logs/*-BLNX*").FullName --out data/datasets/linux
    python -m ml.build_dataset --runs data/datasets/runs_network.jsonl --events (Get-ChildItem "$logs/*-NET*", "$logs/*-BNET*").FullName --out data/datasets/network

Then concatenate the three into `data/datasets/all`. **The command for this step: TBD.**
These commands have **not been run** to check them. Compare the window counts and checksums below after a rebuild. A new
run list can have another checksum than the original one, even with the same runs.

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
Malicious ratio: train **9.9 %** (35 of 355), test **14.0 %** (24 of 171).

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

## The built dataset ("all")

Built with seed 42. The combined feature files were written on **2026-12-24, 00:40** (file time on the owner's machine).

| Split | Windows | Malicious | Benign | Labelled by `ip` | Labelled by `hint` | Runs with windows |
|---|---|---|---|---|---|---|
| train | 355 | 35 | 320 | 20 | 15 | 17 |
| test | 171 | 24 | 147 | 14 | 10 | 10 |

| Scenario | Train windows (malicious) | Test windows (malicious) | Attack runs (train / test) | Benign runs (train / test) |
|---|---|---|---|---|
| AD | 161 (10) | 65 (8) | 4 / 3 | 2 / 1 |
| Linux | 66 (12) | 55 (10) | 4 / 2 | 2 / 1 |
| network | 128 (13) | 51 (6) | 4 / 2 | 2 / 1 |

- 28 runs are listed. `EXR-20261220-LNX02` (Linux attack, train) has no log file, so it has no windows. This is why
  train has 18 listed runs and 17 runs with windows.
- No variant run is in the dataset.
- Dropped windows: **58**. Ambiguous 56 (AD 23, Linux 1, network 32) and over two runs 2 (network). `stats.json` lists
  no other reason.

## Checksums (SHA-256 of the combined files)

| File in `data/datasets/all` | SHA-256 |
|---|---|
| `train_features.csv` | `ccb4d0d511837311bfaf795110c81d979db193da9a682b5f66e6b04416037931` |
| `train_labels.csv` | `17a23a9f89bf49648b62edb9a7e2ce8c4afe87e1723fde8f728a9fbb0212f79d` |
| `test_features.csv` | `9f3d1da69e6bc8b31aa3ced99a8de9140abe3caeac5bdc78a85ec27b02fe9415` |
| `test_labels.csv` | `2e91f9d9f60ee10a4a50c32554f1bd816c00b7aff8dc4be8e509975efc37e249` |

## Checksums of the input files (from the three `stats.json`)

Not compared with the files in git.

    051aae2215f113528892fb7ba88bff8f843c8fc7fb9840af96a21bd864200f11  runs_ad.jsonl
    db457eb34010c760ddb7854292c1db11848404405857b8affb90d1669a7f6cc0  EXR-20261218-AD03.jsonl
    9adc817813c75e59a1697498a16f198958403dc7caa3ab8d0238c9bcbdc17472  EXR-20261218-AD04.jsonl
    5dfd74d7248fcf0d9b1cc6d9410425d88d98e6c38f5a1a84d46cff4448f9ad3e  EXR-20261218-AD05.jsonl
    190a7ab083d919181bca0b842e1960844c97bf28c2932bd35182ded47d681252  EXR-20261222-BAD02.jsonl
    390423e43cda05c3ca03789a19f034a64527de200a29eece1695d00cb5921e40  EXR-20261222-BAD03.jsonl
    9b917e2768a094f273c5356af6c82937ca7f5b441f8378be9b10cc29093aae32  EXR-20261222-BAD04.jsonl
    0b99a5c114864edd1766a435cbf95c055eae3cd7cf93a8bd6a7b71e047421683  EXR-20261223-AD01.jsonl.gz
    ef80e424321b0bf5f12f05b61259cf6d8fba127d441385bc010875af69fef283  EXR-20261223-AD02.jsonl.gz
    72522b0b0f9c466262bc6ce41cd02c4cfcf12ae3c8da26b46b7801d81c8fde41  EXR-20261223-AD03.jsonl.gz
    962282de25832b92688beb81b08dee331479f44e955986fb75ab4fe190967850  EXR-20261223-AD04.jsonl.gz
    48a63cefcfbd35dcda68c6f279258265185b62c43baeb287cce4ec026097f856  runs_linux.jsonl
    99f7f8cc286219c20600ab8d54978aa3df634a29ad45c5871e9c47a0d32416cd  EXR-20261218-LNX02.jsonl.gz
    75e68bc72e459121c4eaf7bcb695754318f904d3a53ede1b5fd85418a64fc63e  EXR-20261222-BLNX01.jsonl.gz
    f04da7b7a9ab5313411d2f06be266b9d54da41c044f134c0ef0249bf5ac64d82  EXR-20261222-BLNX02.jsonl.gz
    9cdd96cd6c09a14f7dab336d3755371b98376b5c8cdbfca412cb913b442dbb67  EXR-20261222-BLNX03.jsonl.gz
    da0e1c427b45ef2f82e5400140b2a38ccdecf6dd7d29b6a73bc1ed2cc0ca8dfb  EXR-20261223-LNX01.jsonl.gz
    34a0781f7486b720d23c373316030f3e215a60c8c478306e88985b916f36907c  EXR-20261223-LNX02.jsonl.gz
    3b724ef05e4d94fc7d0e0e99cc20174ef4d2a7fce7ee9b41f5b3b654a6e22828  EXR-20261223-LNX03.jsonl.gz
    10fb39cadcceb3831ca780c0263a765deda83b861b24e039167e89212d106139  EXR-20261223-LNX04.jsonl.gz
    713af3b11f39528763e6cb6276e30cb326adbeb1b7f2321903da277c37aba1cf  runs_network.jsonl
    47fecc493bddb1863fab9281e6cc96be4b28c856aa7c3490a8a03a7eaf08b038  EXR-20261218-NET02.jsonl.gz
    4b975cf30f4efa5663e4f6289ccf9185ad9935563d827384d201e666e8ca55d0  EXR-20261219-BNET01.jsonl.gz
    91dc638aca18b84b96fd041a61a64a5df5eb90c9d2b8e4d9d692d5fded63bf3a  EXR-20261219-BNET02.jsonl.gz
    6594776e260d9967ef05c002ac128d71ac1f024a9231b52f520137b5364a1de3  EXR-20261219-BNET03.jsonl.gz
    eff506968c990f9eb0c045d7097d3215d890d66fb396728a7690c92c50331fed  EXR-20261220-NET01.jsonl.gz
    8668e8ec40d083bc4f501e418905ff3b8b15eafd32e35fe6819a18bd8f39c79c  EXR-20261223-NET01.jsonl.gz
    67ddf6e38fd883469959704688769407a451ad26659edcb44e6bb73d92fad608  EXR-20261223-NET02.jsonl.gz
    f761b9f5b01c69d18c715f76e3225e5875738905e4a740114ffea0d3486a1f4c  EXR-20261223-NET03.jsonl.gz
    0b07bedf5a14980cd136fd1561de3be324d1d2f8993cc2bbc385b3d566ba9e81  EXR-20261223-NET04.jsonl.gz

## Still TBD

| Item | Value |
|---|---|
| Git commit of the build | TBD |
| Command that concatenates the three scenario datasets | TBD |
