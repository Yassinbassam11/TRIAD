# Model card: Blue ML detectors

Register ID: `AI-BLUE-ANOMALY`. Code: `services/ml/`.

## Purpose

Flags suspicious time windows in lab logs. **Offline evaluation only.** No Blue service on `main` runs the models.

## Model and settings

- Supervised: HistGradientBoosting, `class_weight="balanced"`, seed 42, alert at score 0.5 or more.
- `min_samples_leaf`: `2` on `main` (G-05, PR #212, merged 2026-12-25). The scikit-learn default (20) was the first
  setting tried; its weaker result is kept in [REPORT_411_GANNA.md](../blue/REPORT_411_GANNA.md) for comparison only.
- Isolation Forest, trained on benign windows only, its own default rule.
- 20 features about logons, DNS, network, Kerberos and processes.

## Input and output

- **Input:** one row of features per window. Run IDs, labels and source IPs cannot reach a feature (DEP-02).
- **Output:** a score, an anomaly score and the top features (TreeSHAP when `shap` is installed).

## What a human must check

- Every alert, using the events behind it. A score is not proof.
- The review queue: in the test with `min_samples_leaf=2`, 83 of 147 benign windows went to analyst review.
- That no score is wired into containment. The policy gate already accepts an optional `ml_score` and uses the higher
  of it and the rule confidence. I found no code on `main` that sends one.
- Load only model files that you trained yourself (a model file can run code).

## Measured results

Leak-free test windows (161, 14 malicious).

| Model | Precision | Recall | F1 | Evidence |
|---|---|---|---|---|
| Supervised, `min_samples_leaf=2` | 1.000 | 0.714 | 0.833 | [2026-12-25](../evidence/ml/2026-12-25_g05_leaf2.md) |
| Supervised, `min_samples_leaf=20` | 0.185 | 0.357 | 0.244 | [2026-12-24](../evidence/ml/2026-12-24_g05_evaluation.md) |
| Isolation Forest | 0.170 | 0.571 | 0.262 | same |

- **The result for 2 is not a blind test:** the test results for 20 had been seen. The value 2 was then chosen by
  cross-validation on train runs only.
- Unseen attack variants: not measured.

**Check on 8 new attack runs (24 and 25 December), supervised model, `min_samples_leaf=2`, leak-free windows.** Nothing
was retrained. Ganna repeated the scoring on her laptop with the same script and got the same result.

| Input | Found | Recall | Evidence |
|---|---|---|---|
| One host per scenario, as in training | 10 of 15 | 0.667 | [blind_holdout](../evidence/ml/2026-12-25_blind_holdout.md) |
| All log sources together, as in the live system | 7 of 21 | 0.333 | same |

These are attack runs only, so false alarms and precision cannot be measured on them.

## Limits

- Only 14 leak-free malicious windows.
- With `min_samples_leaf=2`, all 4 leak-free Linux windows are missed.
- The 8 new runs use the same attack scripts as before: new data, not a new kind of attack.
- **Data shift:** with all log sources together, the firewall also logs the attacker's connections (`dst_port_count` is 1 to 3
  instead of 0), and all 3 Kerberoasting windows are missed. Train on all sources together before any live use.
- Hint-labelled windows are left out of these numbers, because the label and a feature can share the same source.
- Trained and tested on our own lab data only.

## Owner

AI (Ganna).
