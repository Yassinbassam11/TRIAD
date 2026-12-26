# Blind check of the ML model on eight new attack runs (G-05)

Made on 25 December 2026 with Claude (Anthropic) in its cloud workspace. **Checked by Ganna (owner of the models) on
26 December:** she ran the scoring again on her laptop, with the same script, the same events and her own G-05 model, and got
the same result in every window. Her output: [2026-12-26_blind_holdout_ganna-output.txt](2026-12-26_blind_holdout_ganna-output.txt).

**Data:** the exported events of these runs were uploaded to that workspace, so lab telemetry left the lab for this check. It
is synthetic: the company and its users are invented. D-005 (Proposed) says that lab telemetry goes to the local model, so
this is an exception to it. The running system still uses only the local model.

- **Model:** trained as in [the SHAP note](2026-12-25_shap_samples.md) (train runs of 18 to 23 December, `min_samples_leaf=2`,
  threshold 0.5). Nothing was retrained or tuned.
- **New runs:** NET02, AD01, LNX01, LNX02 (24 December) and NET01, AD03, AD04, LNX05 (25 December). They were not used for training or
  for choosing any setting. Same attack scripts as before, so this is new data, not a
  new kind of attack.
- **Left out, decided before scoring:** runs with internet on, aborted runs, and runs whose logs did not arrive (NET01 of
  24 December; AD01, AD02 and LNX01 to LNX04 of 25 December).
- **Events:** `scripts/lab/export_events.py` on the services host (live pipeline, 103,623 events). Labels: `ml.labels`.

## Result

| Input | Windows | Supervised found | Isolation Forest found |
|---|---|---|---|
| **A. One host per scenario, as in the training data**, leak-free | 15 | **10 (0.667)** | 8 |
| A, with hint-labelled windows | 26 | 21 (0.808) | 15 |
| **B. All log sources together, as in the live system**, leak-free | 21 | **7 (0.333)** | 16 |
| B, with hint-labelled windows | 32 | 18 (0.563) | 23 |

Per scenario, leak-free, input A: AD 8 of 9, network 2 of 2, Linux 0 of 4.

## What it means

- **A confirms the earlier test** (leak-free recall 0.714 on 14 windows). The Linux misses are the same: one normal SSH logon,
  score 0.327.
- **B shows a data shift.** The training files had only one host per scenario. In the live system OPNsense also logs the
  attacker's connections, so `dst_port_count` is 1 to 3 instead of 0. The model learned "0" as normal for these attacks and
  lowers the score. All three Kerberoasting windows are found with A and missed with B.
- So the model must be trained on all log sources together before any live use. This supports the decision to keep it offline.

## Limits

- These are attack runs only. **False alarms cannot be measured here**, so there is no precision and no confusion matrix.
- 15 and 21 leak-free windows are few: one window changes recall by 5 to 7 points.
- The unseen variant (slow spray) was not run.
