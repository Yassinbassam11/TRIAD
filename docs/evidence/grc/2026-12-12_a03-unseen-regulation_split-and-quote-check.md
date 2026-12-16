# A-03 — reading, splitting and quote-checking a seen and an unseen regulation

script: `python -m grc.ingest.check <pdf> <CODE> --stand-in` (run from `services/grc`, `PYTHONPATH=../../libs;.`) ·
git commit: `74d2ba8` + the paragraph fallback in this branch · date: 2026-12-12 · run by: Ahmed (GRC)

| Document | Role in the test | Source | sha256 (first 12) |
|---|---|---|---|
| GDPR, Regulation (EU) 2016/679, English PDF | seen: the splitter's header rules were checked on it | EUR-Lex, `https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX:32016R0679` | `bd84e63f5b62` |
| NIST SP 800-53 Rev. 5 | **unseen**: no rule was written for its layout | NIST, `https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf` | `fc63bcd61715` |

The PDFs are public but are not committed (size); download them from the links above to re-run.

## Results

| Document | Pages | Clauses | By kind | Stand-in calls | Real quotes kept / rejected | Invented rules rejected / kept |
|---|---|---|---|---|---|---|
| GDPR | 88 | 126 | 99 Article, 11 Chapter, 15 Section, 1 Preamble | 154 | 154 / 0 | 154 / 0 |
| NIST SP 800-53 r5 | 492 | 1012 | 1012 Paragraph (fallback: no heading found) | 982 | 867 / 0 | 982 / 0 |

- GDPR: all 99 articles found once each; no page header ("Official Journal" line) left inside an article.
- NIST: before the fallback the whole document was 1 clause of 492 pages. With the paragraph fallback every page
  has clauses and every clause stays on one page, so each obligation cites a page and a paragraph number.
- NIST: 115 of the 982 parts had no sentence of 20+ characters, so the stand-in proposed no real quote there.

## What this shows and what it does not

- Shows: the reader, the splitter, the paragraph fallback and the quote check work end to end on a document the
  code was not written for, and the quote check rejects every invented rule.
- Does **not** show how well a real model quotes: the stand-in copies its quote from the text. A real-model run
  (local Ollama, role `grc`) is still to do on a machine with the model (G-01).
- Known limits: GDPR restarts "Section 1" in several chapters, so 10 section IDs repeat (title-only clauses, no
  obligations come from them). A word truly broken over a line end keeps its hyphen ("pay-ment").
  NIST needs about 1,000 LLM calls; grouping small paragraphs per call would be a later speed-up.
