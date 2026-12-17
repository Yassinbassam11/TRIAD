# Knowledge-base retrieval: held-out questions (G-06)

- Run once: 2026-12-16T17:46:31+00:00, code at commit `231781d`.
- 6 new questions (3 English, 3 Arabic) from `services/grc/tests/kb_questions_heldout.yaml`, written by Ganna.
- Search over all 335 clauses, no standard filter. Clause hash `090ef22ac23056f6f59341ac74c2b52630e52bec030c43ee321d4d00df57d89f`.
- **qwen3 (`qwen3-embedding:0.6b`, the proposed model) is the reported result.** The nomic indexes are for reference.
- **strict**: only the primary clause counts. **lenient**: primary or an accepted extra (only N05 has one).
- Nothing was changed or tuned after seeing these results.

## Read these numbers with care

- **Only 6 questions**, so the scores are indicative. One question moves an overall score by 0.17 and a language score by 0.33.
- **N02 is probably easy:** its wording is close to our own team summary of ISO 42001 6.1.4.
- These questions are now seen. A later change cannot be judged fairly on them again.

## All (6 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| qwen3 | strict | 0.50 (3/6) | 1.00 (6/6) | 1.00 (6/6) | 0.708 |
| qwen3 | lenient | 0.50 (3/6) | 1.00 (6/6) | 1.00 (6/6) | 0.708 |
| nomic none | strict | 0.50 (3/6) | 0.50 (3/6) | 0.50 (3/6) | 0.508 |
| nomic none | lenient | 0.50 (3/6) | 0.50 (3/6) | 0.50 (3/6) | 0.510 |
| nomic prefix | strict | 0.50 (3/6) | 0.50 (3/6) | 0.50 (3/6) | 0.510 |
| nomic prefix | lenient | 0.50 (3/6) | 0.50 (3/6) | 0.50 (3/6) | 0.511 |

## English (3 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| qwen3 | strict | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |
| qwen3 | lenient | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |
| nomic none | strict | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |
| nomic none | lenient | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |
| nomic prefix | strict | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |
| nomic prefix | lenient | 1.00 (3/3) | 1.00 (3/3) | 1.00 (3/3) | 1.000 |

## Arabic (3 questions)

| Index | Version | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| qwen3 | strict | 0.00 (0/3) | 1.00 (3/3) | 1.00 (3/3) | 0.417 |
| qwen3 | lenient | 0.00 (0/3) | 1.00 (3/3) | 1.00 (3/3) | 0.417 |
| nomic none | strict | 0.00 (0/3) | 0.00 (0/3) | 0.00 (0/3) | 0.015 |
| nomic none | lenient | 0.00 (0/3) | 0.00 (0/3) | 0.00 (0/3) | 0.020 |
| nomic prefix | strict | 0.00 (0/3) | 0.00 (0/3) | 0.00 (0/3) | 0.020 |
| nomic prefix | lenient | 0.00 (0/3) | 0.00 (0/3) | 0.00 (0/3) | 0.022 |

## Rank of each expected clause

| Question | Expected clause | Role | qwen3 | nomic none | nomic prefix |
|---|---|---|---|---|---|
| N01 (en) | `GDPR-Art7(3)` | primary | 1 | 1 | 1 |
| N02 (en) | `ISO42001-6.1.4` | primary | 1 | 1 | 1 |
| N03 (en) | `ISO27001-A.8.13` | primary | 1 | 1 | 1 |
| N04 (ar) | `EG-PDPL-Art8(p2)` | primary | 2 | 99 | 82 |
| N05 (ar) | `EG-PDPL-Art3(p1)` | primary | 4 | 87 | 52 |
| N05 (ar) | `EG-PDPL-Art4(p1)` | extra | 53 | 41 | 37 |
| N06 (ar) | `EG-PDPL-Art4(p1)` | primary | 2 | 41 | 36 |

## Top 5 where no counted clause reached it

- **nomic none, N04**: EG-PDPL-Art33(p1) 0.718, EG-PDPL-Art17 0.703, EG-PDPL-Art33(p2) 0.697, EG-PDPL-Art46 0.694, EG-PDPL-Art33(p3) 0.693
- **nomic none, N05**: EG-PDPL-Art33(p1) 0.702, EG-PDPL-Art13 0.676, EG-PDPL-Art17 0.674, EG-PDPL-Art33(p3) 0.672, EG-PDPL-Art18(p1) 0.668
- **nomic none, N06**: EG-PDPL-Art17 0.718, EG-PDPL-Art33(p1) 0.709, EG-PDPL-Art37 0.701, EG-PDPL-Art32 0.698, EG-PDPL-Art46 0.697
- **nomic prefix, N04**: EG-PDPL-Art33(p1) 0.738, EG-PDPL-Art17 0.723, EG-PDPL-Art32 0.723, EG-PDPL-Art13 0.720, EG-PDPL-Art19 0.715
- **nomic prefix, N05**: EG-PDPL-Art33(p1) 0.712, EG-PDPL-Art13 0.695, EG-PDPL-Art6 0.687, EG-PDPL-Art17 0.684, EG-PDPL-Art19 0.684
- **nomic prefix, N06**: EG-PDPL-Art32 0.728, EG-PDPL-Art17 0.721, EG-PDPL-Art33(p1) 0.720, EG-PDPL-Art13 0.706, EG-PDPL-Art6 0.703

## How to repeat

For each index in `services/grc/tests/kb_compare.py` (`INDEXES`), call `retrieve(question, k=<all clauses>, model=..., prefix_mode=...)` on each question, take the position of the expected clause_id, and score with `scores()` from the same file.
