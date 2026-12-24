"""Tests for regulation upload (A-03): key check, file checks, background extraction. Fake LLM, in-memory PDFs."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

pymupdf = pytest.importorskip("pymupdf")
pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api import regulations  # noqa: E402
from grc.api.app import create_app  # noqa: E402

URL = "/internal/v1/regulations"
GRC = {"X-TRIAD-Key": "test-grc-key"}
REAL = "The shop shall keep a record of every order for five years."
INVENTED = "The shop shall delete all customer data every night."


def make_pdf(*page_lines: list[str]) -> bytes:
    doc = pymupdf.open()
    for lines in page_lines:
        page = doc.new_page()
        for i, line in enumerate(lines):
            page.insert_text((72, 72 + 18 * i), line)
    data = doc.tobytes()
    doc.close()
    return data


PDF = make_pdf(["Article 1", REAL], ["Article 2", "The shop shall encrypt card data at rest."])


class FakeLLM:
    def complete_json(self, **_: object) -> SimpleNamespace:
        items = [{"quote": q, "obligation": "Restated rule.", "actor": "the shop"} for q in (REAL, INVENTED)]
        return SimpleNamespace(model="fake-model", data={"obligations": items})


class BrokenLLM:
    def complete_json(self, **_: object) -> SimpleNamespace:
        raise ConnectionError("model server not reachable")


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


def client(llm=FakeLLM) -> TestClient:
    return TestClient(create_app(llm_factory=llm))


def upload(c: TestClient, data: bytes = PDF, code: str = "SHOP", headers: dict = GRC):
    return c.post(URL, headers=headers, data={"code": code}, files={"file": ("shop.pdf", data, "application/pdf")})


@pytest.mark.unit
def test_upload_answers_202_then_obligations_are_ready_with_citations():
    c = client()
    response = upload(c)
    assert response.status_code == 202
    assert response.json() == {"code": "SHOP", "status": "processing", "pages": 2, "clause_count": 2}
    body = c.get(f"{URL}/SHOP", headers=GRC).json()  # the test client runs the background job before returning
    assert (body["status"], body["filename"], body["reason"]) == ("done", "shop.pdf", None)
    assert [(o["obligation_id"], o["clause_id"], o["page_start"], o["quote"]) for o in body["obligations"]] == [
        ("OBL-SHOP-0001", "Article 1", 1, REAL)]
    assert {r["quote"] for r in body["rejected"]} == {INVENTED, REAL}  # REAL is not in Article 2's text
    assert body["finished_at"].endswith("Z")


@pytest.mark.unit
@pytest.mark.parametrize("headers,code", [({}, 401), ({"X-TRIAD-Key": "wrong"}, 401),
                                          ({"X-TRIAD-Key": "test-red-key"}, 403),
                                          ({"X-TRIAD-Key": "test-blue-key"}, 403)])
def test_only_the_grc_key_may_upload_or_read(headers, code):
    c = client()
    assert upload(c, headers=headers).status_code == code
    assert c.get(f"{URL}/SHOP", headers=headers).status_code == code


@pytest.mark.unit
def test_no_grc_key_configured_disables_upload(monkeypatch):
    monkeypatch.delenv("GRC_API_KEY")
    response = upload(client())
    assert response.status_code == 500 and "GRC_API_KEY is not set" in response.json()["detail"]


@pytest.mark.unit
@pytest.mark.parametrize("data,code,status,problem", [
    (b"<html>Article 1</html>", "SHOP", 422, "not a PDF or DOCX file"),
    (b"PK\x03\x04 broken zip", "SHOP", 422, "unreadable DOCX"),
    (make_pdf([], []), "SHOP", 422, "no text layer"),
    (PDF, "shop", 422, "capital letters"),
])
def test_bad_upload_is_refused_at_once(data, code, status, problem):
    c = client()
    response = upload(c, data=data, code=code)
    assert response.status_code == status and problem in response.json()["detail"]
    assert c.get(f"{URL}/{code}", headers=GRC).status_code == 404  # nothing stored


@pytest.mark.unit
def test_too_large_file_is_refused(monkeypatch):
    monkeypatch.setattr(regulations, "MAX_UPLOAD_BYTES", len(PDF) - 1)
    assert upload(client()).status_code == 413


@pytest.mark.unit
def test_llm_failure_ends_as_failed_with_the_reason():
    c = client(BrokenLLM)
    assert upload(c).status_code == 202
    body = c.get(f"{URL}/SHOP", headers=GRC).json()
    assert body["status"] == "failed"
    assert body["reason"] == "ConnectionError: model server not reachable" and body["obligations"] == []


@pytest.mark.unit
def test_upload_while_processing_is_refused_but_a_finished_one_is_replaced():
    store = regulations.MemoryRegulationStore()
    c = TestClient(create_app(llm_factory=FakeLLM, regulation_store=store))
    store.start("SHOP", "old.pdf", 1, 1)  # still processing
    assert upload(c).status_code == 409
    store.fail("SHOP", "test")
    assert upload(c).status_code == 202
    assert c.get(f"{URL}/SHOP", headers=GRC).json()["filename"] == "shop.pdf"


@pytest.mark.unit
def test_docx_upload_works_like_pdf():
    docx = pytest.importorskip("docx")
    import io

    d = docx.Document()
    for line in ("Article 1", REAL):
        d.add_paragraph(line)
    buffer = io.BytesIO()
    d.save(buffer)
    c = client()
    response = c.post(URL, headers=GRC, data={"code": "SHOPDOC"},
                      files={"file": ("shop.docx", buffer.getvalue(), "application/octet-stream")})
    assert response.status_code == 202 and response.json()["clause_count"] == 1
    body = c.get(f"{URL}/SHOPDOC", headers=GRC).json()
    assert [(o["clause_id"], o["quote"]) for o in body["obligations"]] == [("Article 1", REAL)]


@pytest.mark.unit
def test_unknown_code_is_404():
    assert client().get(f"{URL}/NOPE", headers=GRC).status_code == 404


def post_without_reading(headers: dict[str, str]) -> tuple[int, int]:
    """Call the upload endpoint as raw ASGI. Returns (status, how many times the app asked for the body)."""
    app = create_app(llm_factory=FakeLLM)
    asked, sent = [], []

    async def receive():
        asked.append(1)
        return {"type": "http.request", "body": b"--x--\r\n", "more_body": False}

    async def send(message):
        sent.append(message)

    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/internal/v1/regulations", "raw_path": b"/internal/v1/regulations", "query_string": b"",
             "root_path": "", "headers": [(b"content-type", b"multipart/form-data; boundary=x"), *raw],
             "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80)}
    asyncio.run(app(scope, receive, send))
    return next(m["status"] for m in sent if m["type"] == "http.response.start"), len(asked)


@pytest.mark.parametrize("headers, status", [
    ({"Content-Length": "7"}, 401),                                                        # no key
    ({"Content-Length": "7", "X-TRIAD-Key": "wrong"}, 401),
    ({**GRC, "Content-Length": str(regulations.MAX_UPLOAD_BYTES + 10**6)}, 413),           # says it is too big
    (dict(GRC), 411),                                                                      # does not say
])
def test_key_and_size_are_checked_before_the_body_is_read(headers, status):
    assert post_without_reading(headers) == (status, 0)


def test_the_file_is_parsed_outside_the_event_loop(monkeypatch):
    """Parsing a big file takes seconds; on the event loop it would stop every other GRC request."""
    where, real = [], regulations.read_document

    def spy(data):
        try:
            asyncio.get_running_loop()
            where.append("event loop")
        except RuntimeError:
            where.append("worker thread")
        return real(data)
    monkeypatch.setattr(regulations, "read_document", spy)
    assert upload(client()).status_code == 202
    assert where == ["worker thread"]


class OneBadPartLLM:
    """Fails (a cut-off answer) on the first clause, answers the rest."""

    def __init__(self) -> None:
        self.n = 0

    def complete_json(self, **_: object) -> SimpleNamespace:
        from triad_common.llm import LLMOutputError

        self.n += 1
        if self.n == 1:
            raise LLMOutputError("answer too long, cut at max_tokens (possible repetition loop)", "", 2)
        items = [{"quote": REAL, "obligation": "Restated rule.", "actor": "the shop"}]
        return SimpleNamespace(model="fake-model", data={"obligations": items})


@pytest.mark.unit
def test_a_clause_the_model_cannot_answer_is_listed_as_skipped_and_the_run_is_still_done():
    c = client(OneBadPartLLM)
    assert upload(c).status_code == 202
    body = c.get(f"{URL}/SHOP", headers=GRC).json()
    assert body["status"] == "done" and body["reason"] is None
    assert [(s["clause_id"], s["part"]) for s in body["skipped"]] == [("Article 1", 1)]
    assert "repetition loop" in body["skipped"][0]["reason"]


@pytest.mark.unit
def test_a_normal_upload_lists_nothing_as_skipped():
    c = client()
    upload(c)
    assert c.get(f"{URL}/SHOP", headers=GRC).json()["skipped"] == []
