# Knowledge-base retrieval comparison (G-06)

- Run: 2026-12-16T17:29:46+00:00, script `services/grc/tests/kb_compare.py`.
- 14 questions from `services/grc/tests/kb_questions.yaml`; search over all 335 clauses, no standard filter. Clause hash `090ef22ac23056f6f59341ac74c2b52630e52bec030c43ee321d4d00df57d89f`.
- **strict**: only the primary clause counts. **lenient**: primary or an accepted extra.
- recall@k: share of questions with a counted clause in the top k. MRR: mean of 1 / rank of the first counted clause, over the full ranking (no cut-off).
- The set is small: one question moves an overall score by 0.07, and an Arabic score by 0.25.

## all (14 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| nomic none | strict | 0.43 (6/14) | 0.71 (10/14) | 0.71 (10/14) | 0.555 |
| nomic none | lenient | 0.43 (6/14) | 0.71 (10/14) | 0.71 (10/14) | 0.555 |
| nomic prefix | strict | 0.36 (5/14) | 0.71 (10/14) | 0.79 (11/14) | 0.524 |
| nomic prefix | lenient | 0.36 (5/14) | 0.71 (10/14) | 0.79 (11/14) | 0.524 |
| qwen3 | strict | 0.50 (7/14) | 0.86 (12/14) | 0.93 (13/14) | 0.649 |
| qwen3 | lenient | 0.57 (8/14) | 0.86 (12/14) | 0.93 (13/14) | 0.714 |

## language en (10 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| nomic none | strict | 0.60 (6/10) | 1.00 (10/10) | 1.00 (10/10) | 0.767 |
| nomic none | lenient | 0.60 (6/10) | 1.00 (10/10) | 1.00 (10/10) | 0.767 |
| nomic prefix | strict | 0.50 (5/10) | 0.90 (9/10) | 1.00 (10/10) | 0.669 |
| nomic prefix | lenient | 0.50 (5/10) | 0.90 (9/10) | 1.00 (10/10) | 0.669 |
| qwen3 | strict | 0.50 (5/10) | 0.80 (8/10) | 0.90 (9/10) | 0.633 |
| qwen3 | lenient | 0.60 (6/10) | 0.80 (8/10) | 0.90 (9/10) | 0.700 |

## language ar (4 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| nomic none | strict | 0.00 (0/4) | 0.00 (0/4) | 0.00 (0/4) | 0.026 |
| nomic none | lenient | 0.00 (0/4) | 0.00 (0/4) | 0.00 (0/4) | 0.026 |
| nomic prefix | strict | 0.00 (0/4) | 0.25 (1/4) | 0.25 (1/4) | 0.159 |
| nomic prefix | lenient | 0.00 (0/4) | 0.25 (1/4) | 0.25 (1/4) | 0.160 |
| qwen3 | strict | 0.50 (2/4) | 1.00 (4/4) | 1.00 (4/4) | 0.688 |
| qwen3 | lenient | 0.50 (2/4) | 1.00 (4/4) | 1.00 (4/4) | 0.750 |

## type idea (8 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| nomic none | strict | 0.38 (3/8) | 0.62 (5/8) | 0.62 (5/8) | 0.488 |
| nomic none | lenient | 0.38 (3/8) | 0.62 (5/8) | 0.62 (5/8) | 0.488 |
| nomic prefix | strict | 0.25 (2/8) | 0.75 (6/8) | 0.75 (6/8) | 0.463 |
| nomic prefix | lenient | 0.25 (2/8) | 0.75 (6/8) | 0.75 (6/8) | 0.463 |
| qwen3 | strict | 0.50 (4/8) | 1.00 (8/8) | 1.00 (8/8) | 0.698 |
| qwen3 | lenient | 0.62 (5/8) | 1.00 (8/8) | 1.00 (8/8) | 0.812 |

## type detail (6 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| nomic none | strict | 0.50 (3/6) | 0.83 (5/6) | 0.83 (5/6) | 0.645 |
| nomic none | lenient | 0.50 (3/6) | 0.83 (5/6) | 0.83 (5/6) | 0.645 |
| nomic prefix | strict | 0.50 (3/6) | 0.67 (4/6) | 0.83 (5/6) | 0.605 |
| nomic prefix | lenient | 0.50 (3/6) | 0.67 (4/6) | 0.83 (5/6) | 0.605 |
| qwen3 | strict | 0.50 (3/6) | 0.67 (4/6) | 0.83 (5/6) | 0.583 |
| qwen3 | lenient | 0.50 (3/6) | 0.67 (4/6) | 0.83 (5/6) | 0.583 |

## Rank of the first counted clause (strict / lenient)

| Question | nomic none | nomic prefix | qwen3 |
|---|---|---|---|
| Q01 | 1 / 1 | 1 / 1 | 1 / 1 |
| Q02 | 3 / 3 | 3 / 3 | 1 / 1 |
| Q03 | 1 / 1 | 4 / 4 | 1 / 1 |
| Q04 | 3 / 3 | 9 / 9 | 19 / 19 |
| Q05 | 1 / 1 | 1 / 1 | 9 / 9 |
| Q06 | 2 / 2 | 2 / 2 | 2 / 2 |
| Q07 | 1 / 1 | 1 / 1 | 1 / 1 |
| Q08 | 2 / 2 | 2 / 2 | 3 / 3 |
| Q09 | 1 / 1 | 1 / 1 | 3 / 1 |
| Q10 | 1 / 1 | 1 / 1 | 1 / 1 |
| A01 | 27 / 27 | 60 / 60 | 1 / 1 |
| A02 | 63 / 63 | 15 / 15 | 2 / 2 |
| A03 | 33 / 33 | 19 / 18 | 4 / 2 |
| A04 | 45 / 45 | 2 / 2 | 1 / 1 |

## Not in the top 5 (strict or lenient), with what was returned

### nomic none

- **A01** (strict and lenient); primary `EG-PDPL-Art7(p1)` at rank 27. Top 5: EG-PDPL-Art33(p1) 0.734, EG-PDPL-Art6 0.710, EG-PDPL-Art17 0.710, EG-PDPL-Art46 0.705, EG-PDPL-Art10 0.702
- **A02** (strict and lenient); primary `EG-PDPL-Art2(p2)` at rank 63. Top 5: EG-PDPL-Art33(p1) 0.689, EG-PDPL-Art32 0.663, EG-PDPL-Art46 0.659, EG-PDPL-Art17 0.658, EG-PDPL-Art13 0.657
- **A03** (strict and lenient); primary `EG-PDPL-Art14(p1)` at rank 33. Top 5: EG-PDPL-Art21 0.710, EG-PDPL-Art17 0.708, EG-PDPL-Art33(p1) 0.688, EG-PDPL-Art19 0.687, EG-PDPL-Art6 0.684
- **A04** (strict and lenient); primary `EG-PDPL-Art1(sensitive-data)` at rank 45. Top 5: EG-PDPL-Art33(p1) 0.694, EG-PDPL-Art13 0.656, EG-PDPL-Art41 0.653, EG-PDPL-Art17 0.653, EG-PDPL-Art12(p4) 0.650

### nomic prefix

- **Q04** (strict and lenient); primary `GDPR-Art28(3)` at rank 9. Top 5: PCI-Req7 0.697, GDPR-Art28(6) 0.696, EG-PDPL-Art4(p1) 0.687, GDPR-Art13(2) 0.683, GDPR-Art28(7) 0.680
- **A01** (strict and lenient); primary `EG-PDPL-Art7(p1)` at rank 60. Top 5: EG-PDPL-Art32 0.741, EG-PDPL-Art33(p1) 0.740, EG-PDPL-Art6 0.738, EG-PDPL-Art17 0.721, EG-PDPL-Art19 0.711
- **A02** (strict and lenient); primary `EG-PDPL-Art2(p2)` at rank 15. Top 5: EG-PDPL-Art33(p1) 0.702, EG-PDPL-Art32 0.681, EG-PDPL-Art13 0.672, EG-PDPL-Art19 0.671, EG-PDPL-Art17 0.661
- **A03** (strict and lenient); primary `EG-PDPL-Art14(p1)` at rank 19. Top 5: EG-PDPL-Art21 0.718, EG-PDPL-Art19 0.713, EG-PDPL-Art32 0.706, EG-PDPL-Art20(p1) 0.705, EG-PDPL-Art17 0.704

### qwen3

- **Q04** (strict and lenient); primary `GDPR-Art28(3)` at rank 19. Top 5: EG-PDPL-Art12(p2) 0.570, ISO27001-A.5.34 0.538, GDPR-Art13(2) 0.536, GDPR-Art34(4) 0.525, PCI-Req3 0.518
- **Q05** (strict and lenient); primary `NIST-AC-2` at rank 9. Top 5: NIST-AC-6 0.594, PCI-Req9 0.526, PCI-Req2 0.523, PCI-Req7 0.518, PCI-Req10 0.515
