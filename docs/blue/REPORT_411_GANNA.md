# CNC 411 report: ML detection (G-03, G-05)

Draft by Ganna for Omar's report (O-10). Numbers come from the two G-05 evaluations:
[old setting](../evidence/ml/2026-12-24_g05_evaluation.md) and
[new setting](../evidence/ml/2026-12-25_g05_leaf2.md).

---

## Machine learning detection

### Data and method

The run list has 28 lab runs; one of them has no logs. The dataset is built separately for each scenario (AD, Linux,
network). The train and test split is by run, so windows of one run are never on both sides. Each window is described
by 20 features. The test set has 171 windows from 10 runs.

| Group | Features |
|---|---|
| Auth (6) | `auth_failure_count`, `auth_success_count`, `auth_failure_ratio`, `auth_failure_max_10s`, `auth_failed_users`, `logon_host_count` |
| DNS (5) | `dns_query_count`, `dns_entropy_mean`, `dns_entropy_max`, `dns_name_length_max`, `dns_unique_subdomains` |
| Network (3) | `dst_ip_count`, `dst_port_count`, `deny_count` |
| Kerberos (2) | `kerberos_ticket_count`, `kerberos_rc4_ticket_count` |
| Process (4) | `process_start_count`, `sudo_count`, `cron_change_count`, `setuid_count` |

We compare two models, both with random seed 42:

- **Supervised:** HistGradientBoosting with `class_weight="balanced"` and `min_samples_leaf=2`. It alerts at score
  0.5 or more.
- **Isolation Forest:** trained on benign train windows only. It alerts by its own default rule.

A window is labelled malicious either by the attacker IP or only by a `mitre_hint`. A hint label and a feature can
share the same source, so our main result is **leak-free**: benign windows plus windows labelled by attacker IP. The
10 hint windows are left out, not counted as benign.

### A setting changed after the first test

We first used the scikit-learn default, `min_samples_leaf=20`, and saw its test results. **After that**, we chose a new
value by leave-one-run-out cross-validation on the train runs only
([results](../evidence/ml/2026-12-25_leaf_cv.txt)). The default is too large for 35 malicious training windows. On
train leak-free windows, F1 is 0.102 with 20 and 0.788 with 2. The value 1 gives the same there; 2 is higher on all
train windows (0.871 against 0.852).

Because we had already seen the test results, the new test result is **not a blind test**. We show both.

### Results (leak-free, 161 windows, 14 malicious)

**Supervised, new (`min_samples_leaf=2`)**

| | predicted malicious | predicted benign |
|---|---|---|
| actual malicious | 10 | 4 |
| actual benign | 0 | 147 |

**Supervised, old (`min_samples_leaf=20`)**

| | predicted malicious | predicted benign |
|---|---|---|
| actual malicious | 5 | 9 |
| actual benign | 22 | 125 |

**Isolation Forest (unchanged)**

| | predicted malicious | predicted benign |
|---|---|---|
| actual malicious | 8 | 6 |
| actual benign | 39 | 108 |

| Model | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|
| Supervised, new | 1.000 | 0.714 | 0.833 | 0.975 |
| Supervised, old | 0.185 | 0.357 | 0.244 | 0.807 |
| Isolation Forest | 0.170 | 0.571 | 0.262 | 0.720 |

The new supervised model has no false alarm in this set and finds 10 of 14 malicious windows. The Isolation Forest is
weak: 39 of its 47 alerts are false.

**Accuracy misleads here.** A model that always answers "benign" is right on 147 of 161 windows (0.913), although it
detects nothing. The old model and the Isolation Forest score below it. We therefore report precision and recall.

**Hint rows inflate recall.** The new model detects 10 of 10 hint-labelled windows and 10 of 14 IP-labelled windows.
With all 171 windows its recall is 0.833 instead of 0.714 (F1 0.909). The old model went from 0.357 to 0.625. We do
not use the all-window numbers as our result.

**Per scenario** (recall, all windows, new and old): AD 1.000 (0.375), network 1.000 (1.000), Linux 0.600 (0.600).

**Buckets.** Each window is also put in `alert`, `analyst review` (the models disagree, or the score is from 0.3 to
0.7) or `ignore`. With the new model, the 24 attack windows give 20 alert, 4 review and 0 ignore. The 147 benign
windows give 0 alert, 83 review and 64 ignore.

**Threshold.** The threshold stays at the fixed default 0.5. We did not tune it on the test set. An alert-budget
threshold computed from train data is 0.35; we do not use it.

### Limits

- The new result is not a blind test.
- The leak-free test set has only 14 malicious windows, so one window changes recall by about 7 points.
- All 4 leak-free Linux windows are missed. Linux detections come only from hint-labelled windows.
- 83 of 147 benign windows go to analyst review. This is a large workload for an analyst.
- Training has few malicious examples: 35 of 355 windows.
- In training, 5 of 12 malicious Linux windows have the same features as a benign window (0 of 23 for AD and network).
  With these features, a model cannot separate such pairs.
- Attack stages share windows, so results per technique are not independent.
- ARP spoofing (T1557.002) has no feature of its own, so it is left out of the per-technique table. Its windows are
  in the all-window and per-scenario numbers. In this test set they are hint-labelled, so the leak-free result does
  not include them.
- Unseen variants are not measured. The requirement to test on an unseen variant is **not tested**.

### Decision

The ML models are used for **offline evaluation only**. They are **not connected to containment**: no model score
starts or approves a response action. The new result has no false alarm, but it comes from a small test set that is
not blind, has no unseen variant and misses the leak-free Linux windows. This is not enough to let a score act on a
host.
