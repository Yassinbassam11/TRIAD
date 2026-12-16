"""Tests for the PDF reader (A-03). The PDFs are built in memory with team-written text."""
from __future__ import annotations

import pytest

pymupdf = pytest.importorskip("pymupdf")
from grc.ingest.clauses import split_clauses  # noqa: E402
from grc.ingest.readers import ReadError, read_pdf  # noqa: E402


def make_pdf(*page_lines: list[str]) -> bytes:
    doc = pymupdf.open()
    for lines in page_lines:
        page = doc.new_page()
        for i, line in enumerate(lines):
            page.insert_text((72, 72 + 18 * i), line)
    data = doc.tobytes()
    doc.close()
    return data


@pytest.mark.unit
def test_pages_are_numbered_from_one_in_order():
    pages = read_pdf(make_pdf(["Article 1", "The shop shall log orders."], ["Article 2", "It shall back up data."]))
    assert [n for n, _ in pages] == [1, 2]
    assert "The shop shall log orders." in pages[0][1]


@pytest.mark.unit
def test_reader_output_feeds_the_splitter():
    pages = read_pdf(make_pdf(["Article 1", "The shop shall log orders."], ["Article 2", "It shall back up data."]))
    assert [(c.clause_id, c.page_start, c.text) for c in split_clauses(pages)] == [
        ("Article 1", 1, "The shop shall log orders."), ("Article 2", 2, "It shall back up data.")]


@pytest.mark.unit
@pytest.mark.parametrize("data,problem", [
    (b"PK\x03\x04 a zip or docx file", "not a PDF file"),
    (b"%PDF-1.7 broken body", "unreadable PDF"),
])
def test_non_pdf_and_broken_pdf_are_refused(data, problem):
    with pytest.raises(ReadError, match=problem):
        read_pdf(data)


@pytest.mark.unit
def test_pdf_without_text_is_refused():
    with pytest.raises(ReadError, match="no text layer"):
        read_pdf(make_pdf([], []))
