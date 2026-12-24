# CNC 411 report: ML detection (G-03, G-05)

Draft by Ganna for Omar's report (O-10). Numbers come from
[the G-05 evaluation](../evidence/ml/2026-12-24_g05_evaluation.md).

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

- **Supervised:** HistGradientBoosting with `class_weight="balanced"`. It alerts at score 0.5 or more.
- **Isolation Forest:** trained on benign train windows only. It alerts by its own default rule.

A window is labelled malicious either by the attacker IP or only by a `mitre_hint`. A hint label and a feature can
share the same source, so our main result is **leak-free**: benign windows plus windows labelled by attacker IP. The
10 hint windows are left out, not counted as benign.

### Results (leak-free, 161 windows, 14 malicious)

**Supervised model**

| | predicted malicious | predicted benign |
|---|---|---|
| actual malicious | 5 | 9 |
| actual benign | 22 | 125 |

**Isolation Forest**

| | predicted malicious | predicted benign |
|---|---|---|
| actual malicious | 8 | 6 |
| actual benign | 39 | 108 |

| Model | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|
| Supervised | 0.185 | 0.357 | 0.244 | 0.807 |
| Isolation Forest | 0.170 | 0.571 | 0.262 | 0.720 |

Both models are weak. The supervised model misses 9 of 14 malicious windows, and 22 of its 27 alerts are false. The
Isolation Forest finds more, but 39 of its 47 alerts are false.

**Accuracy misleads here.** A model that always answers "benign" is right on 147 of 161 windows (0.913). This is
higher than both of our models, although it detects nothing. We therefore report precision and recall.

**Hint rows inflate recall.** On hint-labelled windows the supervised model detects 10 of 10; on IP-labelled windows
it detects 5 of 14. With all 171 windows its recall rises from 0.357 to 0.625. We do not use that number as our
result.

**Threshold.** The threshold stays at the fixed default 0.5. We did not tune it on the test set. Our threshold sweep
is shown only as a curve.

### Limits

- The leak-free test set has only 14 malicious windows, so one window changes recall by about 7 points.
- Training has few malicious examples: 35 of 355 windows.
- In training, 5 of 12 malicious Linux windows have the same features as a benign window (0 of 23 for AD and network).
  With these features, a model cannot separate such pairs.
- Attack stages share windows, so results per technique are not independent.
- ARP spoofing (T1557.002) has no feature of its own, so it is left out of the per-technique table. Its windows are
  in the all-window and per-scenario numbers. In this test set they are hint-labelled, so the leak-free result does
  not include them.
- There are no unseen variant runs. The requirement to test on an unseen variant is **not tested**.

### Decision

The ML models are used for **offline evaluation only**. They are **not connected to containment**: no model score
starts or approves a response action. With this false-alarm level, an automatic action would often hit normal
activity.
