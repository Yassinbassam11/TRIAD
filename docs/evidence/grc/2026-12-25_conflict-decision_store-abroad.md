# One flagged conflict: storing or sending data abroad (419-V2)

| | |
|---|---|
| Candidate | `CAND-STORE-ABROAD`: GDPR Article 45 against PDPL Article 14 |
| Decision | A real conflict |
| Decided by | Ahmed, recorded under the synthetic CISO user `c.owner` |
| Time | 2026-12-25T08:29:13Z |
| Audit entry | `c.owner`, `conflict.decide`, `CAND-STORE-ABROAD` |

**Reason** (drafted by Claude, approved by Ahmed): GDPR Art. 45(1) allows a transfer to an adequate country with no
specific authorisation. PDPL Art. 14 forbids the same transfer without a licence or permit from the Center. A transfer
process built only for GDPR would break Egyptian law.

Screenshots: `docs/evidence/ui/2026-12-25_a04-conflict-list_local.png` and `..._a04-conflict-decision_local.png`.

## Limits

- **What "conflict" means here:** the same transfer, without a licence, is lawful under one law and unlawful under the
  other. A company that gets the licence can obey both.
- **The screen does not show the GDPR sentence that matters.** Extraction keeps duties only. The permission in Art. 45(1)
  is not a duty, so the GDPR quotes on screen are about the European Commission. Read Art. 45(1) in the law itself.
- The PDPL text is an **unofficial** English translation and the Executive Regulations were not read. Art. 15 exceptions
  (express consent) were not weighed in the reason. This is not legal advice.
- Run on a local GRC and console with the saved real-model extractions. Conflict decisions are kept in memory, and the
  audit database was temporary, so this file is the lasting record.
