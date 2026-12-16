"""Read an uploaded regulation into page text (A-03, SRS M08-02; PyMuPDF as chosen in D-013).

Output: [(page_number, text), ...] with pages counted from 1, the input of clauses.split_clauses().
The file is read from bytes, never executed or saved, and a file that is not a readable PDF is refused.
"""
from __future__ import annotations

import pymupdf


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
