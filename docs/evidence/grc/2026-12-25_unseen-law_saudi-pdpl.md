# Run on an unseen law: the Saudi Personal Data Protection Law (A-03, A-04)

A law that was not used while building the system, run through upload, extraction and mapping with no change to the code
or rules.

| | |
|---|---|
| File | `PersonalDataProtectionLaw.pdf`, 16 pages, English, SDAIA-branded copy from <https://misa.gov.sa/app/uploads/2025/08/PersonalDataProtectionLaw.pdf> |
| Code | `main` at `d9e42a0` |
| Model | `qwen3.5:4b` on local Ollama |
| Date | 2026-12-25 |
| Time | extraction 1,473 s (about 25 min), mapping 8,090 s (about 2 h 15 min) |
| Model calls | 121 (113 ok, 8 cut off at the output limit); 125,878 prompt and 33,231 output tokens |

## Extraction

| Clauses | Duties kept | Refused by the checks | Parts skipped |
|---|---|---|---|
| 43 | 71 (from 24 clauses) | 5 (quote not found word for word) | 0 |

## Mapping

| Duties | Met | Partly met | Not met | Links | Links refused by the checks |
|---|---|---|---|---|---|
| 71 | 55 | 16 | 0 | 193 | 57 |

Link types: 102 overlapping, 59 equivalent, 32 partially overlapping. All 193 are **proposed**: no person has reviewed
them. Most refusals were a quote not copied word for word; 7 were duplicate links.

**Update, same day.** The run used `main` at `d9e42a0`, before the two verdict rules were merged. The same saved links
with the rules now on `main` (`8474b00`) give **45 met and 26 partly met**, 0 not met. The links did not change; the
model was not run again. This is what the Regulations tab shows now.

## What the run shows

- The upload, extraction and mapping steps worked on a new document without changes.
- **A missed heading.** "Article 30" is printed on page 11 but is not in the PDF's text, so the splitter found no heading
  and Article 30's text was read as part of Article 29. Duties quoted from it carry the wrong article number.
- **"Met" is probably too generous.** 55 of 71 duties are "met" and none "not met", for a law the company's controls were
  not written for. One general control (`CTL-GOV-01`, the security policy) took 46 of the 193 links.
- The "not applicable" rule covers GDPR only, so duties of the Saudi authority can be counted as the company's duties.

## Limits

- No accuracy figure: kept duties and links were not checked against the law by a person, and missed duties were not
  counted. A kept duty only means the quote passed the checks.
- The law is another data protection law, so it is an easier test than a very different document.
- I did not confirm that this copy is the current amended text.
- The extracted quotes are not in the repository. They stay on the machine that ran it.
