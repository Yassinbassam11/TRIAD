"""Read an uploaded regulation into page text (A-03, SRS M08-02; PyMuPDF and python-docx as chosen in D-013).

Output: [(page_number, text), ...] with pages counted from 1, the input of clauses.split_clauses().
The file is read from bytes, never executed or saved. read_document() picks the reader from the file's first bytes
(not its name): "%PDF-" -> PDF, a zip with word/document.xml -> DOCX. Anything else is refused.

DOCX has no pages: pages exist only when Word lays the text out. Word saves two hints, which are counted: page
breaks the author inserted, and a "last rendered page break" marker where each page began when the file was last
saved by Word. A file with neither is all page 1; the clause's article number is then the citation.
"""
from __future__ import annotations

import io
import zipfile

import docx
import pymupdf
from docx.oxml.ns import qn

MAX_UNZIPPED_BYTES = 40 * 1024 * 1024  # a small .docx that unzips to gigabytes (zip bomb) is refused


class ReadError(ValueError):
    """The upload is not a readable document."""


def read_pdf(data: bytes) -> list[tuple[int, str]]:
    """Page text in reading order. A PDF with no text at all (a scan) is refused: we do no OCR."""
    if not data.startswith(b"%PDF-"):
        raise ReadError("not a PDF file")
    try:
        with pymupdf.open(stream=data, filetype="pdf") as doc:
            if doc.needs_pass:
                raise ReadError("the PDF is password-protected")
            pages = [(i + 1, page.get_text("text", sort=True)) for i, page in enumerate(doc)]
    except (pymupdf.FileDataError, RuntimeError) as exc:
        raise ReadError(f"unreadable PDF: {exc}") from exc
    if not any(text.strip() for _, text in pages):
        raise ReadError("the PDF has no text layer (scanned?); OCR is not supported")
    return pages


def page_breaks(element) -> tuple[int, int]:
    """(breaks before any text, breaks after text) inside one paragraph or table, in document order."""
    before = after = 0
    seen_text = False
    for node in element.iter(qn("w:t"), qn("w:br"), qn("w:lastRenderedPageBreak")):
        if node.tag == qn("w:t"):
            seen_text = seen_text or bool(node.text and node.text.strip())
        elif node.tag == qn("w:lastRenderedPageBreak") or node.get(qn("w:type")) == "page":
            if seen_text:
                after += 1
            else:
                before += 1
    return before, after


def element_text(element) -> str:
    """Text of a body paragraph, or of a table row by row (cells joined by ' | ')."""
    if element.tag == qn("w:tbl"):
        rows = ["".join(t.text or "" for t in row.iter(qn("w:t"))) for row in element.iter(qn("w:tr"))]
        return "\n".join(r for r in rows if r.strip())
    return "".join(t.text or "" for t in element.iter(qn("w:t")))


def read_docx(data: bytes) -> list[tuple[int, str]]:
    """Body paragraphs and tables in order. Each one becomes its own block (blank line between), on its page."""
    try:  # step 1: look inside the zip before unpacking anything
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names, unzipped = archive.namelist(), sum(info.file_size for info in archive.infolist())
    except zipfile.BadZipFile as exc:
        raise ReadError(f"unreadable DOCX: {exc}") from exc
    if "word/document.xml" not in names:
        raise ReadError("not a Word document (no word/document.xml)")
    if unzipped > MAX_UNZIPPED_BYTES:
        raise ReadError(f"the document unpacks to more than {MAX_UNZIPPED_BYTES // (1024 * 1024)} MB")
    try:  # step 2: parse it
        body = docx.Document(io.BytesIO(data)).element.body
    except Exception as exc:  # noqa: BLE001 - any parser error means an unreadable file, never a 500
        raise ReadError(f"unreadable DOCX: {type(exc).__name__}") from exc
    pages: dict[int, list[str]] = {}
    page = 1
    for element in body.iterchildren(qn("w:p"), qn("w:tbl")):
        before, after = page_breaks(element)
        page += before
        text = element_text(element)
        if text.strip():
            pages.setdefault(page, []).append(text)
        page += after
    if not pages:
        raise ReadError("the document has no text")
    return [(number, "\n\n".join(blocks)) for number, blocks in sorted(pages.items())]


def read_document(data: bytes) -> list[tuple[int, str]]:
    """Pick the reader from the first bytes of the file, never from its name."""
    if data.startswith(b"%PDF-"):
        return read_pdf(data)
    if data.startswith(b"PK\x03\x04"):
        return read_docx(data)
    raise ReadError("not a PDF or DOCX file")
