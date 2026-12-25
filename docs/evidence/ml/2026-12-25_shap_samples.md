# SHAP samples from the test set (G-04 output, for the CNC 411 report)

Made on 25 December 2026 in a cloud workspace, not on a lab machine, from the files on `main`:
`tests/fixtures/lab_runs/` and `services/ml`. **Ganna (owner of the models) has not checked it yet.**

## How

1. `ml.build_dataset` once per scenario (ad, linux, network), as the README of the lab runs says, then the four CSV
   files of the three scenarios joined in that order.
2. `ml.train`, `ml.predict` and `ml.evaluate` with their defaults (seed 42, `min_samples_leaf=2`).
3. `Detector.predict` for the top features. Method reported by the code: `tree_shap`.

Versions: scikit-learn 1.9.1 (as pinned), shap 0.54.1 (`requirements.txt` pins 0.51.0).

## Check against the published result

| | This run | [G-05 result](2026-12-25_g05_leaf2.md) |
|---|---|---|
| Test windows / malicious | 171 / 24 | 171 / 24 |
| Leak-free TP, FP, TN, FN | 10, 0, 147, 4 | 10, 0, 147, 4 |
| Precision, recall, F1 | 1.000, 0.714, 0.833 | 1.000, 0.714, 0.833 |
| Isolation Forest TP, FP, TN, FN | 8, 39, 108, 6 | 8, 39, 108, 6 |

## Samples

Contributions are in log-odds. A positive value pushes towards "attack".

| Run | Window (UTC) | Entity | Truth | Score | Top features: value (contribution) |
|---|---|---|---|---|---|
| EXR-20261223-AD02 | 23 Dec 20:55 | 10.10.30.50 | T1110.003 | 1.000 | `auth_failure_count` 23 (+17.76); `auth_success_count` 0 (-1.54) |
| EXR-20261223-AD02 | 23 Dec 20:57 | 10.10.30.50 | T1558.003 | 1.000 | `kerberos_ticket_count` 4 (+6.82); `auth_success_count` 1 (+4.44) |
| EXR-20261223-NET01 | 23 Dec 20:52 | 10.10.20.50 | T1071.004 | 1.000 | `dns_query_count` 132 (+14.25); `dst_port_count` 0 (+2.46) |
| EXR-20261223-LNX02 | 23 Dec 20:53 | 10.10.30.50 | T1548.003 | **0.327, missed** | `auth_success_count` 1 (+3.26); `dst_port_count` 0 (+2.65) |

## Why the model misses the four Linux windows

All four misses (LNX02 20:53 and 20:55, LNX03 21:01 and 21:03) have the score 0.327 and the same top features: one
successful SSH logon from 10.10.30.50. Benign windows of EXR-20261222-BLNX03 (for example 22 Dec 20:24, 20:26 and 20:29)
have the same score and the same top features. So these features cannot separate the two. At threshold 0.3 all 14 attack
windows are found, with 44 false alarms.

## Limits

- The four rows were picked by hand to show one example per attack type and one miss. They are not a random sample.
- The first three are labelled by attacker IP, so they are in the leak-free set.
- This is not a new evaluation: same data, same split, same settings.
