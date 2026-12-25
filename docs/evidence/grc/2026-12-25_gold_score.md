# Mapping engine on the gold set (G-08, M09-02)

Synthetic gold set. Labels: first draft by Claude, reviewed. The model never saw them.

| setting | value |
|---|---|
| model | qwen3.5:4b |
| provider | ollama |
| max_tokens | 512 |
| timeout_s | 120 |
| max_attempts | 3 |
| reasoning_effort | none |
| gold file sha256 (LF line endings) | e27d0a118ca268405f0876728e65c78d9af5b5a5b65b8e145640011cb5efd309 |

The hash is of the gold file used in this run (commit `4bcdb77`). Two comment lines changed later; the 20 pairs did not.
The file with those comment edits hashes to `63d1604ca9e015b70be8ae2ba13d0c9a6ad2f407b65cf9ad10785ed447d3c498`.

## Summary

| measure | result |
|---|---|
| Pairs scored | 20 of 20 |
| Pairs not scored (model call failed) | 0 |
| Link found, where a link is expected | 10 of 15 |
| Type correct, of the links found | 2 of 10 |
| Link and type correct, where a link is expected | 2 of 15 |
| No link, where no mapping is expected | 3 of 4 |
| Framework-specific correct | 0 of 1 |
| Conflict detection | not measured (the mapping engine has no conflict relation) |

## Pairs

| pair | requirement | control | expected | link found | engine says | type correct | result | conflict | other links (not scored) | note |
|---|---|---|---|---|---|---|---|---|---|---|
| GM-01 | GDPR-Art17(1) | CTL-DAT-01 | overlapping | no | - | - | wrong | - | CTL-DAT-03, CTL-ACC-04 | refused: obligation_quote is not copied word for word from GDPR-Art17(1) (min 3 words) |
| GM-02 | EG-PDPL-Art14(p1) | CTL-DAT-02 | partial | yes | equivalent | no | wrong | not measured | CTL-SUP-01, CTL-DAT-01, CTL-GOV-01 |  |
| GM-03 | NIST-AC-6 | CTL-ACC-03 | equivalent | yes | equivalent | yes | correct | - | CTL-ACC-01, CTL-ACC-02, CTL-GOV-01 |  |
| GM-04 | PCI-Req8 | CTL-ACC-01 | partial | yes | overlapping | no | wrong | - | CTL-ACC-04 |  |
| GM-05 | ISO27001-A.8.13 | CTL-BCK-01 | equivalent | yes | equivalent | yes | correct | - | CTL-GOV-01 | refused: ISO27001-A.8.13 -> CTL-BCK-01 is already linked |
| GM-06 | GDPR-Art33(1) | CTL-INC-02 | equivalent | no | - | - | wrong | - | CTL-LOG-01, CTL-LOG-02, CTL-INC-01 | refused: control_quote is not copied word for word from CTL-INC-02 (min 3 words) |
| GM-07 | NIST-SC-8 | CTL-CRY-01 | overlapping | no | - | - | wrong | - | - | refused: obligation_quote is not copied word for word from NIST-SC-8 (min 3 words) |
| GM-08 | PCI-Req3 | CTL-CRY-02 | partial | yes | equivalent | no | wrong | - | CTL-DAT-01, CTL-DAT-02, CTL-ACC-03 |  |
| GM-09 | ISO27001-A.8.15 | CTL-LOG-01 | overlapping | yes | equivalent | no | wrong | - | CTL-LOG-02, CTL-GOV-01 | refused: ISO27001-A.8.15 -> CTL-LOG-01 is already linked; refused: ISO27001-A.8.15 -> CTL-LOG-01 is already linked |
| GM-10 | NIST-RA-3 | CTL-GOV-02 | partial | yes | equivalent | no | wrong | - | CTL-GOV-01 |  |
| GM-11 | PCI-Req10 | CTL-LOG-02 | partial | yes | overlapping | no | wrong | - | CTL-LOG-01, CTL-ACC-03 |  |
| GM-12 | GDPR-Art28(1) | CTL-SUP-01 | overlapping | yes | equivalent | no | wrong | - | CTL-GOV-01, CTL-GOV-02, CTL-ACC-01, CTL-ACC-02 |  |
| GM-13 | EG-PDPL-Art7(p1) | CTL-INC-02 | overlapping | no | - | - | wrong | - | CTL-LOG-01, CTL-INC-03 | refused: control_quote is not copied word for word from CTL-INC-02 (min 3 words) |
| GM-14 | ISO42001-6.1.2 | CTL-GOV-02 | framework-specific | yes | equivalent | no | wrong | - | CTL-GOV-01, CTL-DAT-03 |  |
| GM-15 | NIST30-T2-3 | CTL-VUL-01 | partial | no | - | - | wrong | - | CTL-DEV-02, CTL-LOG-01 | refused: obligation_quote is not copied word for word from NIST30-T2-3 (min 3 words) |
| GM-16 | GDPR-Art30(1) | CTL-DAT-03 | overlapping | yes | equivalent | no | wrong | - | CTL-DAT-01, CTL-GOV-01 |  |
| GM-17 | EG-PDPL-Art17 | CTL-NET-02 | no mapping | no | - | - | correct | - | CTL-GOV-01, CTL-HR-01, CTL-LOG-01 |  |
| GM-18 | PCI-Req9 | CTL-HR-01 | no mapping | yes | partial | - | wrong | - | CTL-GOV-01, CTL-ACC-04 |  |
| GM-19 | ISO42001-9.2 | CTL-CRY-01 | no mapping | no | - | - | correct | - | CTL-GOV-01, CTL-GOV-02, CTL-LOG-01, CTL-LOG-02, CTL-DEV-02 |  |
| GM-20 | NIST-MP-6 | CTL-DEV-03 | no mapping | no | - | - | correct | - | CTL-DAT-01, CTL-DAT-02, CTL-GOV-01 |  |

## Refused proposals

| requirement | control | reason |
|---|---|---|
| GDPR-Art17(1) | CTL-DAT-01 | obligation_quote is not copied word for word from GDPR-Art17(1) (min 3 words) |
| PCI-Req8 | CTL-ACC-02 | obligation_quote is not copied word for word from PCI-Req8 (min 3 words) |
| PCI-Req8 | CTL-ACC-03 | control_quote is not copied word for word from CTL-ACC-03 (min 3 words) |
| ISO27001-A.8.13 | CTL-BCK-01 | ISO27001-A.8.13 -> CTL-BCK-01 is already linked |
| GDPR-Art33(1) | CTL-INC-02 | control_quote is not copied word for word from CTL-INC-02 (min 3 words) |
| GDPR-Art33(1) | CTL-INC-03 | control_quote is not copied word for word from CTL-INC-03 (min 3 words) |
| NIST-SC-8 | CTL-CRY-01 | obligation_quote is not copied word for word from NIST-SC-8 (min 3 words) |
| NIST-SC-8 | CTL-NET-01 | obligation_quote is not copied word for word from NIST-SC-8 (min 3 words) |
| NIST-SC-8 | CTL-DEV-01 | obligation_quote is not copied word for word from NIST-SC-8 (min 3 words) |
| NIST-SC-8 | CTL-DEV-02 | obligation_quote is not copied word for word from NIST-SC-8 (min 3 words) |
| ISO27001-A.8.15 | CTL-LOG-01 | ISO27001-A.8.15 -> CTL-LOG-01 is already linked |
| ISO27001-A.8.15 | CTL-LOG-01 | ISO27001-A.8.15 -> CTL-LOG-01 is already linked |
| PCI-Req10 | CTL-LOG-01 | PCI-Req10 -> CTL-LOG-01 is already linked |
| PCI-Req10 | CTL-LOG-01 | obligation_quote is not copied word for word from PCI-Req10 (min 3 words) |
| EG-PDPL-Art7(p1) | CTL-INC-02 | control_quote is not copied word for word from CTL-INC-02 (min 3 words) |
| NIST30-T2-3 | CTL-VUL-01 | obligation_quote is not copied word for word from NIST30-T2-3 (min 3 words) |
| NIST30-T2-3 | CTL-DEV-01 | obligation_quote is not copied word for word from NIST30-T2-3 (min 3 words) |
| NIST30-T2-3 | CTL-GOV-02 | obligation_quote is not copied word for word from NIST30-T2-3 (min 3 words) |
| EG-PDPL-Art17 | CTL-GOV-02 | control_quote is not copied word for word from CTL-GOV-02 (min 3 words) |
| EG-PDPL-Art17 | CTL-DAT-01 | obligation_quote is not copied word for word from EG-PDPL-Art17 (min 3 words) |
| PCI-Req9 | CTL-GOV-02 | control_quote is not copied word for word from CTL-GOV-02 (min 3 words) |
| PCI-Req9 | CTL-ACC-03 | control_quote is not copied word for word from CTL-ACC-03 (min 3 words) |

## Errors

None.

## Limits

- 20 pairs is a small sample.
- The obligation is the whole knowledge-base clause (for ISO and PCI our own one-line summary). The product sends one extracted sentence, so its results can differ.
- Links to controls outside the gold pair have no label, so they are not scored.

The sha256 above is of the gold file as it was scored. Afterwards only its header comments were corrected (who drafted
and reviewed the labels); no pair or label changed. The file now has sha256
`b09cecd69ee015b040a6a8762a892386027fdede24d8c63f72e0616d073fa34d` (LF line endings).
