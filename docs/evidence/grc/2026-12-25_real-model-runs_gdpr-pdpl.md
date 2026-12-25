# Real local-model runs on GDPR and PDPL (counts only)

- Model: `qwen3.5:4b` through Ollama, on one team laptop, 24-25 December 2026.
- Counts only. No law text is stored here or anywhere in the repo (D-015). The full results stay on the laptop.
- GDPR: official English PDF. PDPL: an **unofficial** English translation.
- **These are not held-out tests.** The splitter was written with GDPR in view, and the extraction was changed (skip
  a part the model cannot answer, PR #207) after the first GDPR attempts.

## Obligation extraction

| regulation | pages | clauses | obligations kept | refused by the checks | text parts skipped | time |
|---|---|---|---|---|---|---|
| GDPR | 88 | 126 | 188 | 22 | 14 | 171 min |
| PDPL | 30 | 57 | 55 | 1 | 3 | 31 min |

"Kept" means the quote was found word for word. It does not mean the list of obligations is complete or correct, and
no person has checked it against the law.

Skipped parts, which a person has to read:

- GDPR: Preamble (part 21), Preamble (part 24), Preamble (part 26), Article 12 (part 1), Article 35 (part 1), Article 36 (part 1), Article 43 (part 1), Article 49 (part 1), Article 57 (part 1), Article 60 (part 1), Article 61 (part 1), Article 62 (part 1), Article 65 (part 1), Article 83 (part 1).
- PDPL: Article 4 (part 1), Article 5 (part 1), Article 9 (part 1).

## Mapping (GDPR only)

PDPL was not mapped. The GDPR mapping took 406 min. Links accepted by the checks: 546; proposals refused: 135.

| verdict (188 obligations) | at run time | with the two rules of PR #215 (not merged yet) |
|---|---|---|
| met | 159 | 58 |
| partly met | 24 | 44 |
| not met | 1 | 0 |
| not reviewed | 4 | 2 |
| not applicable (public-body duty) | - | 84 |

The second column applies the rules to the saved run; the model was not run again. **No link has been reviewed by a
person**, so "met" is a proposal, not compliance.

## Model calls and tokens

| run | calls | answered | cut off at the length limit | prompt tokens | output tokens |
|---|---|---|---|---|---|
| GDPR extraction | 179 | 140 | 39 | 117,319 | 35,150 |
| GDPR mapping | 201 | 188 | 13 | 297,679 | 74,769 |
| PDPL extraction | 61 | 55 | 6 | 20,479 | 7,452 |

A cut-off answer is retried once; a text part is skipped when both tries are cut off. Times are wall-clock on one
laptop, and the PDPL run shared it with other work for part of the time.
