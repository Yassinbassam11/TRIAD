# Optimizer: what to buy for a given budget (synthetic safeguards)

- Script: `scripts/optimizer_evidence.py` (same numbers as `python -m grc.optimizer`)
- Inputs: `data/horusmart/safeguards.yaml` (sha256 b6d4192cfffa), `data/horusmart/risks.yaml` (sha256 b5459a961449)
- Date: 2026-12-24; method: `iso27005_nist80030`; risk before = the estimate in `risks.yaml`
- Data: **synthetic**. Every cost and every after-likelihood is a team assumption for the fictional HorusMart (see the header of the safeguards file). The results show how the optimizer behaves, not what a real company would pay.
- Rule: at most one safeguard per risk; the answer is exact (dynamic programming, D-033) and ties are broken by most reduction, then lower cost, then lower IDs.

## Chosen set for four budgets

| budget EGP | chosen | cost EGP | reduction (points) | points per 100,000 EGP | left EGP |
|---|---|---|---|---|---|
| 50,000 | SG-11, SG-14 | 50,000 | 9 | 18 | 0 |
| 100,000 | SG-02, SG-10, SG-11 | 90,000 | 16 | 17.78 | 10,000 |
| 200,000 | SG-01, SG-09, SG-11, SG-14 | 200,000 | 29 | 14.5 | 0 |
| 400,000 | SG-01, SG-04, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 390,000 | 44 | 11.28 | 10,000 |

## Why, for a 200,000 EGP budget

| safeguard | risk | cost EGP | score before → after | reduction |
|---|---|---|---|---|
| SG-01 Parameterised queries in product search and a review of that code | RSK-SHOP-WEB-001 | 80,000 | 20 → 10 | 10 |
| SG-09 Long random passwords for service accounts (managed accounts) | RSK-DC01-001 | 70,000 | 15 → 5 | 10 |
| SG-11 SSH key login only, password login off | RSK-LNX-APP01-001 | 20,000 | 9 → 3 | 6 |
| SG-14 Send the edge firewall logs to the SIEM | RSK-FW-FORTIGATE-001 | 30,000 | 6 → 3 | 3 |

Reasons given by the optimizer for every safeguard:

- SG-01: Chosen: it lowers RSK-SHOP-WEB-001 from 20 to 10 (10 points) for 80,000 EGP, 12.5 points per 100,000 EGP.
- SG-02: Not chosen: SG-01 was chosen for the same risk RSK-SHOP-WEB-001, and only one is taken per risk.
- SG-03: Not chosen: SG-01 was chosen for the same risk RSK-SHOP-WEB-001, and only one is taken per risk.
- SG-04: Not chosen: a better use of the budget exists. Alone it would give 4 points for 50,000 EGP; the chosen set gives 29 points.
- SG-05: Not chosen: a better use of the budget exists. Alone it would give 12 points for 180,000 EGP; the chosen set gives 29 points.
- SG-06: Not chosen: a better use of the budget exists. Alone it would give 3 points for 45,000 EGP; the chosen set gives 29 points.
- SG-07: Not chosen: a better use of the budget exists. Alone it would give 6 points for 150,000 EGP; the chosen set gives 29 points.
- SG-08: Not chosen: a better use of the budget exists. Alone it would give 4 points for 40,000 EGP; the chosen set gives 29 points.
- SG-09: Chosen: it lowers RSK-DC01-001 from 15 to 5 (10 points) for 70,000 EGP, 14.29 points per 100,000 EGP.
- SG-10: Not chosen: SG-09 was chosen for the same risk RSK-DC01-001, and only one is taken per risk.
- SG-11: Chosen: it lowers RSK-LNX-APP01-001 from 9 to 3 (6 points) for 20,000 EGP, 30 points per 100,000 EGP.
- SG-12: Not chosen: SG-11 was chosen for the same risk RSK-LNX-APP01-001, and only one is taken per risk.
- SG-13: Not chosen: a better use of the budget exists. Alone it would give 4 points for 55,000 EGP; the chosen set gives 29 points.
- SG-14: Chosen: it lowers RSK-FW-FORTIGATE-001 from 6 to 3 (3 points) for 30,000 EGP, 10 points per 100,000 EGP.

## Budget sweep: the chosen set changes as the budget grows

| budget EGP | chosen | total reduction | cost EGP |
|---|---|---|---|
| 0 | none | 0 | 0 |
| 29,800 | SG-11 | 6 | 20,000 |
| 59,600 | SG-02, SG-11 | 11 | 55,000 |
| 89,400 | SG-02, SG-11, SG-14 | 14 | 85,000 |
| 119,200 | SG-02, SG-09, SG-12 | 18 | 113,000 |
| 149,000 | SG-02, SG-09, SG-11 | 21 | 125,000 |
| 178,800 | SG-01, SG-09, SG-11 | 26 | 170,000 |
| 208,600 | SG-01, SG-09, SG-11, SG-14 | 29 | 200,000 |
| 238,400 | SG-01, SG-08, SG-09, SG-11 | 30 | 210,000 |
| 268,200 | SG-01, SG-04, SG-08, SG-09, SG-11 | 34 | 260,000 |
| 298,000 | SG-01, SG-04, SG-08, SG-09, SG-11, SG-14 | 37 | 290,000 |
| 327,800 | SG-01, SG-04, SG-08, SG-09, SG-11, SG-13 | 38 | 315,000 |
| 357,600 | SG-01, SG-04, SG-08, SG-09, SG-11, SG-13, SG-14 | 41 | 345,000 |
| 387,400 | SG-01, SG-04, SG-08, SG-09, SG-11, SG-13, SG-14 | 41 | 345,000 |
| 417,200 | SG-01, SG-04, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 44 | 390,000 |
| 447,000 | SG-01, SG-05, SG-08, SG-09, SG-11, SG-13 | 46 | 445,000 |
| 476,800 | SG-01, SG-05, SG-08, SG-09, SG-11, SG-13, SG-14 | 49 | 475,000 |
| 506,600 | SG-01, SG-05, SG-08, SG-09, SG-11, SG-13, SG-14 | 49 | 475,000 |
| 536,400 | SG-01, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 52 | 520,000 |
| 566,200 | SG-01, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 52 | 520,000 |
| 596,000 | SG-01, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 52 | 520,000 |
| 625,800 | SG-01, SG-05, SG-07, SG-08, SG-09, SG-11, SG-13, SG-14 | 55 | 625,000 |
| 655,600 | SG-01, SG-05, SG-07, SG-08, SG-09, SG-11, SG-13, SG-14 | 55 | 625,000 |
| 685,400 | SG-03, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 57 | 680,000 |
| 715,200 | SG-03, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 57 | 680,000 |
| 745,000 | SG-03, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 57 | 680,000 |
| 774,800 | SG-03, SG-05, SG-06, SG-08, SG-09, SG-11, SG-13, SG-14 | 57 | 680,000 |
| 785,000 | SG-03, SG-05, SG-07, SG-08, SG-09, SG-11, SG-13, SG-14 | 60 | 785,000 |

The chosen set changes at 19 of the 28 budgets in the sweep.
