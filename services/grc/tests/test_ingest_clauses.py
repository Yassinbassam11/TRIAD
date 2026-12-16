"""Tests for the clause splitter (A-03, SRS M08-02). The texts are team-written, not copied from any regulation."""
from __future__ import annotations

import pytest
from grc.ingest.clauses import PREAMBLE, split_clauses

PAGES = [
    (1, "Intro text before any article.\nArticle 1\nThe shop shall keep a record of every order.\n"),
    (2, "Article 2 - Security\nThe shop shall encrypt card data,\nas set out in Article 1.\n"),
    (3, "It shall also test backups every month.\nArticle 3\n"),
]


@pytest.mark.unit
def test_clauses_keep_article_and_page():
    clauses = split_clauses(PAGES)
    assert [(c.clause_id, c.page_start, c.page_end) for c in clauses] == [
        (PREAMBLE, 1, 1), ("Article 1", 1, 1), ("Article 2", 2, 3), ("Article 3", 3, 3)]


@pytest.mark.unit
def test_body_text_and_title():
    by_id = {c.clause_id: c for c in split_clauses(PAGES)}
    assert by_id["Article 1"].text == "The shop shall keep a record of every order."
    assert by_id["Article 2"].title == "Security"
    assert by_id["Article 2"].text.endswith("It shall also test backups every month.")  # runs over the page break
    assert by_id["Article 3"].text == ""  # empty clause kept for the analyst


@pytest.mark.unit
@pytest.mark.parametrize("line", [
    "as set out in Article 1.",                     # reference inside a sentence
    "Article 6 of Regulation 12 applies here.",     # wrapped line that starts with the word
    "Articles 5 and 6",
])
def test_references_are_not_headings(line):
    clauses = split_clauses([(1, f"Article 1\n{line}\n")])
    assert [c.clause_id for c in clauses] == ["Article 1"]
    assert clauses[0].text == line


@pytest.mark.unit
@pytest.mark.parametrize("heading,clause_id,title", [
    ("Article 12", "Article 12", None),
    ("  Art. 4a: Scope", "Article 4a", "Scope"),
    ("Section 3 — Records", "Section 3", "Records"),
    ("Clause 7", "Clause 7", None),
])
def test_generic_heading_forms(heading, clause_id, title):
    [clause] = split_clauses([(5, f"{heading}\nbody text\n")])
    assert (clause.clause_id, clause.title, clause.page_start) == (clause_id, title, 5)


@pytest.mark.unit
def test_chapter_title_does_not_stick_to_the_article_before():
    clauses = split_clauses([(1, "Article 4\nLast rule of chapter one.\nCHAPTER II\nPrinciples\nArticle 5\nNext.\n")])
    assert [(c.clause_id, c.text) for c in clauses] == [
        ("Article 4", "Last rule of chapter one."), ("Chapter II", "Principles"), ("Article 5", "Next.")]


@pytest.mark.unit
def test_running_header_and_footer_are_removed():
    pages = [(n, f"Shop Rules Gazette, issue 7, page {n}\nArticle {n}\nRule number {n} applies.\nVersion 2026 / p{n}\n")
             for n in range(1, 5)]
    clauses = split_clauses(pages)
    assert [c.text for c in clauses] == [f"Rule number {n} applies." for n in range(1, 5)]


@pytest.mark.unit
def test_heading_at_the_top_of_every_page_is_not_a_header():
    rules = ["Keep order records.", "Encrypt card data.", "Test backups monthly."]
    pages = [(n, f"Article {n}\n{rule}\n") for n, rule in enumerate(rules, start=1)]
    assert [c.clause_id for c in split_clauses(pages)] == ["Article 1", "Article 2", "Article 3"]


@pytest.mark.unit
def test_body_line_repeated_inside_pages_is_kept():
    # The same sentence on every page, but in the middle of the page (not at the edge), is real text.
    pages = [(n, f"Header {n}\nArticle {n}\nThe shop shall keep records.\nMore text.\nEven more.\nFooter\n")
             for n in range(1, 4)]
    assert all("The shop shall keep records." in c.text for c in split_clauses(pages))


@pytest.mark.unit
def test_no_preamble_when_document_starts_with_a_heading():
    assert split_clauses([(1, "Article 1\ntext\n")])[0].clause_id == "Article 1"


@pytest.mark.unit
def test_document_without_headings_falls_back_to_paragraphs():
    pages = [(1, "AC-1 POLICY\nThe organization shall write a policy.\n\nIt shall review it yearly.\n"),
             (2, "continues on the next page.\n\n__________\n\n42\n")]
    clauses = split_clauses(pages)
    assert [(c.clause_id, c.page_start, c.page_end, c.text) for c in clauses] == [
        ("Paragraph 1", 1, 1, "AC-1 POLICY\nThe organization shall write a policy."),
        ("Paragraph 2", 1, 1, "It shall review it yearly."),
        ("Paragraph 3", 2, 2, "continues on the next page."),   # a page break ends a paragraph
    ]  # "__________" and "42" have no letter: skipped


@pytest.mark.unit
def test_one_heading_is_enough_to_skip_the_fallback():
    clauses = split_clauses([(1, "Intro.\n\nMore intro.\nSection 1\nBody.\n")])
    assert [c.clause_id for c in clauses] == [PREAMBLE, "Section 1"]
