"""Split a regulation's page text into clauses that keep their article and page number (A-03, SRS M08-02).

Input: the pages of one document as (page_number, text), from the PDF/DOCX reader.
Output: one Clause per heading such as "Article 5", with the text up to the next heading.

A line counts as a heading only when it STARTS with the heading word and number and holds nothing else, except
an optional title after a dash or colon ("Article 5 - Principles"). So "as set out in Article 6" in the middle of
a sentence, or a wrapped line "Article 6 of Regulation (EU) ...", is body text, not a new clause.

The heading words are generic (Article, Art., Section, Clause), not tuned to one regulation, so a document the
code has never seen can still be split (SRS M08-02, "unseen regulation").
"""
from __future__ import annotations

import re
from dataclasses import dataclass

HEADING = re.compile(r"^\s*(Article|Art\.|Section|Clause)\s+(\d+[A-Za-z]?)\s*(?:[-–—:]\s*(?P<title>\S.*?))?\s*$")
PREAMBLE = "Preamble"  # text before the first heading (e.g. GDPR recitals): kept, so nothing is lost


@dataclass(frozen=True)
class Clause:
    clause_id: str       # "Article 5", "Section 3", or "Preamble"
    title: str | None    # only when written on the heading line
    page_start: int
    page_end: int
    text: str            # the body, heading line not included; quotes are checked against this text


def split_clauses(pages: list[tuple[int, str]]) -> list[Clause]:
    """Clauses in document order. Empty clauses (a heading with no text) are kept: the analyst should see them."""
    clauses: list[Clause] = []
    current = {"id": PREAMBLE, "title": None, "start": pages[0][0] if pages else 1, "end": None, "lines": []}

    def close() -> None:
        text = "\n".join(current["lines"]).strip()
        if current["id"] != PREAMBLE or text:
            end = current["end"] or current["start"]
            clauses.append(Clause(current["id"], current["title"], current["start"], end, text))

    for page_number, text in pages:
        for line in text.splitlines():
            match = HEADING.match(line)
            if match:
                close()
                word = "Article" if match.group(1) == "Art." else match.group(1)
                current = {"id": f"{word} {match.group(2)}", "title": match.group("title"), "start": page_number,
                           "end": None, "lines": []}
            else:
                current["lines"].append(line)
                if line.strip():
                    current["end"] = page_number
    close()
    return clauses
