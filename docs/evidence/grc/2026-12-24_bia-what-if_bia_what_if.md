# BIA worked numbers: both rules failing (what-if)

- Script: `scripts/bia_worked_numbers.py`
- Inputs: `data/horusmart/assets.yaml` (sha256 7a61b2a6f69a), `data/horusmart/scenarios/bia_what_if.yaml` (sha256 b937a23eee9d)
- Date: 2026-12-24
- Data: **synthetic what-if**, a copy of the register with the changes below. The real register is unchanged and fails 0 of 8 assets. Red and Blue never see this.

Rule 1: RTO + WRT <= MTD. Rule 2: backup interval <= RPO. All values in minutes. The rules are checked separately.

## Changes

| asset | number | was | now | why |
|---|---|---|---|---|
| AST-SHOP-WEB | wrt_minutes | 60 | 150 | The shop database grew, so checking the restored data now takes 2.5 h instead of 1 h |
| AST-MOBILE-API | backup_interval_minutes | 30 | 120 | To save storage cost, backups were moved from every 30 min to every 2 h |
| AST-DC01 | rto_minutes | 60 | 90 | The domain controller restore was re-planned: bringing it back now takes 90 min, not 60 |
| AST-DC01 | wrt_minutes | 30 | 60 | Checking directory data after a restore now takes 60 min, not 30 |
| AST-DC01 | backup_interval_minutes | 60 | 240 | The directory backup job was moved to every 4 h |

## Worked numbers

| asset | rule 1 before | rule 1 after | rule 2 before | rule 2 after |
|---|---|---|---|---|
| AST-SHOP-WEB | 180 <= 240: ok | 270 <= 240: **FAILS by 30 min** | 10 <= 15: ok | 10 <= 15: ok |
| AST-MOBILE-API | 360 <= 480: ok | 360 <= 480: ok | 30 <= 60: ok | 120 <= 60: **FAILS by 60 min** |
| AST-DC01 | 90 <= 120: ok | 150 <= 120: **FAILS by 30 min** | 60 <= 60: ok | 240 <= 60: **FAILS by 180 min** |

## What the CISO could do

- **AST-SHOP-WEB, rule 1:** RTO 120 + WRT 150 = 270 is 30 min over MTD 240. Cut RTO + WRT by 30 min, or have the business accept an MTD of at least 270.
- **AST-MOBILE-API, rule 2:** backup every 120 min is 60 min longer than RPO 60. Back up at least every 60 min, or have the business accept an RPO of at least 120.
- **AST-DC01, rule 1:** RTO 90 + WRT 60 = 150 is 30 min over MTD 120. Cut RTO + WRT by 30 min, or have the business accept an MTD of at least 150.
- **AST-DC01, rule 2:** backup every 240 min is 180 min longer than RPO 60. Back up at least every 60 min, or have the business accept an RPO of at least 240.

## Summary

- 3 of 8 assets fail in the what-if; 5 still pass.
- Rule 1 only: AST-SHOP-WEB. Rule 2 only: AST-MOBILE-API. Both: AST-DC01.
