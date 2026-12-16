"""Split a regulation's page text into clauses that keep their article and page number (A-03, SRS M08-02).

Input: the pages of one document as (page_number, text), from the PDF/DOCX reader.
Output: one Clause per heading such as "Article 5", with the text up to the next heading.

A line counts as a heading only when it STARTS with the heading word and number and holds nothing else, except
an optional title after a dash or colon ("Article 5 - Principles"). So "as set out in Article 6" in the middle of
a sentence, or a wrapped line "Article 6 of Regulation (EU) ...", is body text, not a new clause.

The heading words are generic (Article, Art., Section, Clause, Chapter, Part; any letter case; Arabic or Roman
numbers), not tuned to one regulation, so a document the code has never seen can still be split (SRS M08-02,
"unseen regulation"). Chapter and Part headings get their own clause so their titles do not stick to the end of
the article before them.

Page headers and footers (e.g. "L 119/36 EN Official Journal ... 4.5.2016" on every GDPR page) are removed
first: see drop_page_furniture().

Fallback: a document with no heading at all (e.g. a control catalogue) is split into paragraphs instead, one clause
"Paragraph N" per block of text between blank lines, so every obligation still cites a page. A page break also ends
a paragraph. Blocks without any letter (separator lines like "_____", lone page numbers) are skipped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

HEADING = re.compile(r"^\s*(?i:(Article|Art\.|Section|Clause|Chapter|Part))\s+(\d+[A-Za-z]?|[IVXLC]+)"
                     r"\s*(?:[-–—:]\s*(?P<title>\S.*?))?\s*$")
PREAMBLE = "Preamble"  # text before the first heading (e.g. GDPR recitals): kept, so nothing is lost
PARAGRAPH_BREAK = re.compile(r"\n\s*\n")


def shape(line: str) -> str:
    """A line with every number replaced by '#' and spaces squeezed: 'L 119/36  EN' -> 'L #/# EN'."""
    return re.sub(r"\s+", " ", re.sub(r"\d+", "#", line)).strip()


def drop_page_furniture(pages: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Remove running headers and footers: the first or last non-empty line of a page, when its shape (numbers
    ignored) is also the first or last line of at least half of the pages. Needs 3+ pages. A heading is never
    removed (on short pages "Article #" can be at the edge of every page)."""
    if len(pages) < 3:
        return pages

    def edges(text: str) -> list[str]:
        lines = [line for line in text.splitlines() if line.strip()]
        return [lines[0], lines[-1]] if lines else []

    counts: dict[str, int] = {}
    for _, text in pages:
        for s in {shape(line) for line in edges(text) if not HEADING.match(line)}:
            counts[s] = counts.get(s, 0) + 1
    furniture = {s for s, n in counts.items() if n * 2 >= len(pages)}
    cleaned = []
    for number, text in pages:
        at_edge = set(edges(text))
        kept = [line for line in text.splitlines() if not (line in at_edge and shape(line) in furniture)]
        cleaned.append((number, "\n".join(kept)))
    return cleaned


@dataclass(frozen=True)
class Clause:
    clause_id: str       # "Article 5", "Section 3", or "Preamble"
    title: str | None    # only when written on the heading line
    page_start: int
    page_end: int
    text: str            # the body, heading line not included; quotes are checked against this text


def split_clauses(pages: list[tuple[int, str]]) -> list[Clause]:
    """Clauses in document order. Empty clauses (a heading with no text) are kept: the analyst should see them.
    With no heading at all, falls back to paragraphs (see module docstring)."""
    pages = drop_page_furniture(pages)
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
                word = "Article" if match.group(1).lower() == "art." else match.group(1).capitalize()
                current = {"id": f"{word} {match.group(2)}", "title": match.group("title"), "start": page_number,
                           "end": None, "lines": []}
            else:
                current["lines"].append(line)
                if line.strip():
                    current["end"] = page_number
    close()
    if all(c.clause_id == PREAMBLE for c in clauses):
        return paragraph_clauses(pages)
    return clauses


def paragraph_clauses(pages: list[tuple[int, str]]) -> list[Clause]:
    """One clause per paragraph, numbered through the whole document; each stays on one page."""
    blocks = [(number, block.strip()) for number, text in pages for block in PARAGRAPH_BREAK.split(text)]
    kept = [(number, block) for number, block in blocks if re.search(r"[^\W\d_]", block)]  # has a letter
    return [Clause(f"Paragraph {i}", None, number, number, block) for i, (number, block) in enumerate(kept, start=1)]
