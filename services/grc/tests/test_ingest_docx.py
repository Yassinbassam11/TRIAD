"""Tests for the DOCX reader (A-03). Word files are built in memory with team-written text."""
from __future__ import annotations

import io
import zipfile

import pytest

docx = pytest.importorskip("docx")
pytest.importorskip("pymupdf")
from docx.enum.text import WD_BREAK  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from grc.ingest import readers  # noqa: E402
from grc.ingest.clauses import split_clauses  # noqa: E402
from grc.ingest.readers import ReadError, read_document, read_docx  # noqa: E402


def to_bytes(document) -> bytes:
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def shop_rules() -> bytes:
    d = docx.Document()
    d.add_paragraph("Article 1")
    d.add_paragraph("The shop shall keep a record of every order.")
    d.add_paragraph("Article 2")
    run = d.add_paragraph("The shop shall encrypt card data.").add_run()
    run.add_break(WD_BREAK.PAGE)  # author's page break after the text: the next paragraph is on page 2
    d.add_paragraph("It shall also test backups every month.")
    return to_bytes(d)


@pytest.mark.unit
def test_docx_pages_and_clauses():
    pages = read_docx(shop_rules())
    assert [n for n, _ in pages] == [1, 2]
    clauses = split_clauses(pages)
    assert [(c.clause_id, c.page_start, c.page_end) for c in clauses] == [("Article 1", 1, 1), ("Article 2", 1, 2)]
    assert clauses[1].text.endswith("It shall also test backups every month.")


@pytest.mark.unit
def test_word_rendered_page_marker_counts_as_a_new_page():
    d = docx.Document()
    d.add_paragraph("Article 1")
    para = d.add_paragraph()
    para.add_run()._r.append(OxmlElement("w:lastRenderedPageBreak"))  # Word: a page started here (before text)
    para.add_run("Text that Word placed on page two.")
    assert read_docx(to_bytes(d)) == [(1, "Article 1"), (2, "Text that Word placed on page two.")]


@pytest.mark.unit
def test_document_without_page_hints_is_page_one():
    d = docx.Document()
    for line in ("Article 1", "Rule one.", "Article 2", "Rule two."):
        d.add_paragraph(line)
    assert [n for n, _ in read_docx(to_bytes(d))] == [1]


@pytest.mark.unit
def test_table_text_is_kept_row_by_row():
    d = docx.Document()
    d.add_paragraph("Article 3")
    table = d.add_table(rows=2, cols=2)
    for r, (a, b) in enumerate([("Data", "Keep for"), ("Orders", "five years")]):
        table.cell(r, 0).text, table.cell(r, 1).text = a, b
    [(_, text)] = read_docx(to_bytes(d))
    assert text == "Article 3\n\nDataKeep for\nOrdersfive years"


def zip_with(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.unit
@pytest.mark.parametrize("data,problem", [
    (b"PK\x03\x04 not really a zip", "unreadable DOCX"),
    (zip_with({"hello.txt": b"hi"}), "no word/document.xml"),
    (zip_with({"word/document.xml": b"<not xml"}), "unreadable DOCX"),
    (to_bytes(docx.Document()), "no text"),
])
def test_bad_docx_is_refused(data, problem):
    with pytest.raises(ReadError, match=problem):
        read_docx(data)


@pytest.mark.unit
def test_zip_bomb_is_refused_before_unpacking(monkeypatch):
    monkeypatch.setattr(readers, "MAX_UNZIPPED_BYTES", 1000)
    with pytest.raises(ReadError, match="unpacks to more than"):
        read_docx(zip_with({"word/document.xml": b"<w/>", "big.bin": b"0" * 5000}))


@pytest.mark.unit
def test_reader_is_chosen_by_content_not_by_name():
    assert read_document(shop_rules())[0][0] == 1  # a DOCX
    pdf = pytest.importorskip("pymupdf").open()
    pdf.new_page().insert_text((72, 72), "Article 1")
    assert [(n, text.strip()) for n, text in read_document(pdf.tobytes())] == [(1, "Article 1")]
    with pytest.raises(ReadError, match="not a PDF or DOCX file"):
        read_document(b"<html>Article 1</html>")


@pytest.mark.unit
def test_a_document_that_unpacks_to_41_mb_is_refused():
    """The parser needs many times the unpacked size in memory, so the limit is well below that."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", b" " * (41 * 1024 * 1024))
    with pytest.raises(ReadError, match="unpacks to more than 40 MB"):
        read_docx(data.getvalue())
