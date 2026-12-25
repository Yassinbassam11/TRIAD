> Newer results with `min_samples_leaf=2`: [2026-12-25_g05_leaf2.md](2026-12-25_g05_leaf2.md). The numbers below use the old value (20).

# Evaluation report (G-05, M06-05)

Test windows: 171 in 10 runs; normal: 171; variant: 0. Supervised model at threshold 0.5; Isolation Forest at its own default rule. Headline numbers use normal (non-variant) windows only.

## Headline: leak-free subset

Benign windows plus malicious windows labelled by attacker IP. Windows labelled only by a `mitre_hint` are left out (10 windows), not counted as benign.

| model | windows | runs | tp | fp | tn | fn | precision | recall | f1 | accuracy | note |
|---|---|---|---|---|---|---|---|---|---|---|---|
| supervised | 161 | 10 | 5 | 22 | 125 | 9 | 0.185 | 0.357 | 0.244 | 0.807 | SMALL SAMPLE (malicious < 20) |
| isolation_forest | 161 | 10 | 8 | 39 | 108 | 6 | 0.170 | 0.571 | 0.262 | 0.720 | SMALL SAMPLE (malicious < 20) |

## All test windows (normal runs)

Includes hint-labelled windows, so the label and a feature can share the same source. Read with care.

| model | windows | runs | tp | fp | tn | fn | precision | recall | f1 | accuracy | note |
|---|---|---|---|---|---|---|---|---|---|---|---|
| supervised | 171 | 10 | 15 | 22 | 125 | 9 | 0.405 | 0.625 | 0.492 | 0.819 |  |
| isolation_forest | 171 | 10 | 14 | 39 | 108 | 10 | 0.264 | 0.583 | 0.364 | 0.713 |  |

## Recall per technique

Malicious normal windows only. `ip_windows` is the part labelled by attacker IP.

| technique | windows | runs | ip_windows | recall_supervised | recall_isolation_forest | note |
|---|---|---|---|---|---|---|
| T1053.003 | 6 | 2 | 2 | 0.667 | 0.667 | SMALL SAMPLE (windows < 20) |
| T1071.004 | 2 | 2 | 2 | 1.000 | 1.000 | SMALL SAMPLE (windows < 20) |
| T1110.003 | 6 | 3 | 6 | 0.500 | 1.000 | SMALL SAMPLE (windows < 20) |
| T1548.003 | 4 | 2 | 2 | 0.500 | 0.500 | SMALL SAMPLE (windows < 20) |
| T1558.003 | 2 | 2 | 2 | 0.000 | 0.000 | SMALL SAMPLE (windows < 20) |

Left out of the per-technique table:

- T1557.002: ARP spoofing has no feature of its own; its windows are excluded from the per-technique table only

## Recall per scenario

| scenario | windows | runs | ip_windows | recall_supervised | recall_isolation_forest | note |
|---|---|---|---|---|---|---|
| ad | 8 | 3 | 8 | 0.375 | 0.750 | SMALL SAMPLE (windows < 20) |
| linux | 10 | 2 | 4 | 0.600 | 0.600 | SMALL SAMPLE (windows < 20) |
| network | 6 | 2 | 2 | 1.000 | 0.333 | SMALL SAMPLE (windows < 20) |

## Threshold sweep (supervised model, leak-free subset)

This is a curve, not a tuning step. The operating point is the fixed default 0.5. Do NOT pick a threshold from this table and report the result on the same test set: that would be tuned on the test set. Full tables: `sweep_leak_free.csv`, `sweep_all.csv`.

| threshold | tp | fp | tn | fn | precision | recall | f1 | false_alarm_rate | note |
|---|---|---|---|---|---|---|---|---|---|
| 0.000 | 14 | 147 | 0 | 0 | 0.087 | 1.000 | 0.160 | 1.000 | SMALL SAMPLE (malicious < 20) |
| 0.050 | 14 | 108 | 39 | 0 | 0.115 | 1.000 | 0.206 | 0.735 | SMALL SAMPLE (malicious < 20) |
| 0.100 | 14 | 93 | 54 | 0 | 0.131 | 1.000 | 0.231 | 0.633 | SMALL SAMPLE (malicious < 20) |
| 0.150 | 14 | 93 | 54 | 0 | 0.131 | 1.000 | 0.231 | 0.633 | SMALL SAMPLE (malicious < 20) |
| 0.200 | 14 | 93 | 54 | 0 | 0.131 | 1.000 | 0.231 | 0.633 | SMALL SAMPLE (malicious < 20) |
| 0.250 | 13 | 74 | 73 | 1 | 0.149 | 0.929 | 0.257 | 0.503 | SMALL SAMPLE (malicious < 20) |
| 0.300 | 13 | 74 | 73 | 1 | 0.149 | 0.929 | 0.257 | 0.503 | SMALL SAMPLE (malicious < 20) |
| 0.350 | 13 | 74 | 73 | 1 | 0.149 | 0.929 | 0.257 | 0.503 | SMALL SAMPLE (malicious < 20) |
| 0.400 | 13 | 71 | 76 | 1 | 0.155 | 0.929 | 0.265 | 0.483 | SMALL SAMPLE (malicious < 20) |
| 0.450 | 13 | 71 | 76 | 1 | 0.155 | 0.929 | 0.265 | 0.483 | SMALL SAMPLE (malicious < 20) |
| 0.500 | 5 | 22 | 125 | 9 | 0.185 | 0.357 | 0.244 | 0.150 | SMALL SAMPLE (malicious < 20) |
| 0.550 | 5 | 22 | 125 | 9 | 0.185 | 0.357 | 0.244 | 0.150 | SMALL SAMPLE (malicious < 20) |
| 0.600 | 5 | 22 | 125 | 9 | 0.185 | 0.357 | 0.244 | 0.150 | SMALL SAMPLE (malicious < 20) |
| 0.650 | 5 | 21 | 126 | 9 | 0.192 | 0.357 | 0.250 | 0.143 | SMALL SAMPLE (malicious < 20) |
| 0.700 | 5 | 21 | 126 | 9 | 0.192 | 0.357 | 0.250 | 0.143 | SMALL SAMPLE (malicious < 20) |
| 0.750 | 5 | 9 | 138 | 9 | 0.357 | 0.357 | 0.357 | 0.061 | SMALL SAMPLE (malicious < 20) |
| 0.800 | 5 | 8 | 139 | 9 | 0.385 | 0.357 | 0.370 | 0.054 | SMALL SAMPLE (malicious < 20) |
| 0.850 | 5 | 7 | 140 | 9 | 0.417 | 0.357 | 0.385 | 0.048 | SMALL SAMPLE (malicious < 20) |
| 0.900 | 0 | 0 | 147 | 14 | n/a | 0.000 | n/a | 0.000 | SMALL SAMPLE (malicious < 20) |
| 0.950 | 0 | 0 | 147 | 14 | n/a | 0.000 | n/a | 0.000 | SMALL SAMPLE (malicious < 20) |
| 1.000 | 0 | 0 | 147 | 14 | n/a | 0.000 | n/a | 0.000 | SMALL SAMPLE (malicious < 20) |

Figure: sweep_leak_free.png.

Alert-budget threshold: 0.9 keeps the false-alarm rate on TRAIN benign windows at or below 0.01. It comes from train data only. Its test numbers are in the sweep row of the same threshold. TRAIN benign windows are optimistic for the supervised model (it saw them in training), so this threshold is informational, not a final operating point.

## Variant windows (separate, never in the headline)

No variant windows.

## Decision buckets

alert: score >= 0.9, or score >= 0.5 and the Isolation Forest agrees. analyst review: the models disagree, or the score is in [0.3, 0.7]. ignore: the rest. These limits are fixed defaults and must not be tuned on the test set. Analyst review is never auto-actioned: Blue SOAR must not use it as an input to containment.

Normal test windows (false alarms = benign windows in `alert`; review is a workload, not an alert):

| group | bucket | windows | share | group_windows | runs | note |
|---|---|---|---|---|---|---|
| attack | alert | 15 | 0.625 | 24 | 7 |  |
| attack | analyst review | 9 | 0.375 | 24 | 7 |  |
| attack | ignore | 0 | 0.000 | 24 | 7 |  |
| benign | alert | 16 | 0.109 | 147 | 3 |  |
| benign | analyst review | 75 | 0.510 | 147 | 3 |  |
| benign | ignore | 56 | 0.381 | 147 | 3 |  |

Variant windows:

No variant windows.

No variant windows: no blind-spot statement.

Feature drift of the variant windows: run `python -m ml.drift` (needs the feature files).

