"""GET /internal/v1/conflicts and POST .../decision (A-04, OQ-04, 419-C6): candidates, both quotes, human decision."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.ingest.obligations import Extraction, Obligation  # noqa: E402
from grc.ingest.registry import MemoryRegulationStore  # noqa: E402
from grc.mapping.conflicts import default_candidates_path, load_candidates  # noqa: E402

pytestmark = pytest.mark.unit
CISO = {"X-TRIAD-Key": "test-grc-key", "X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}
ANALYST = CISO | {"X-TRIAD-Role": "soc_analyst"}
BLUE = {"X-TRIAD-Key": "test-blue-key"}                  # set by conftest.py
RED = {"X-TRIAD-Key": "test-red-key"}
PAIRS = ["CAND-REPORT-DUTY", "CAND-TELL-PEOPLE", "CAND-STORE-ABROAD", "CAND-ERASURE",
         "CAND-TRANSFER-KSA"]


def obl(reg, number, clause, page, quote):
    return Obligation(f"OBL-{reg}-{number:04d}", reg, clause, page, page, quote, "restated", "controller", "llm:fake")


GDPR = [obl("GDPR", 1, "Article 33", 52, "quote from gdpr 33"), obl("GDPR", 2, "Article 34", 52, "quote from gdpr 34"),
        obl("GDPR", 3, "Article 45", 61, "quote from gdpr 45"), obl("GDPR", 4, "Article 17", 43, "quote from gdpr 17")]
PDPL = [obl("PDPL", 1, "Article 7", 3, "promulgation article seven"),           # the promulgation article: skipped
        obl("PDPL", 2, "Article 7", 11, "the law's own article seven"),
        obl("PDPL", 3, "Article 14", 14, "quote from pdpl 14"), obl("PDPL", 4, "Article 3", 7, "quote from pdpl 3")]


@pytest.fixture(autouse=True)
def grc_key(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")


def upload(store, code, obligations, status="done"):
    record = store.start(code, f"{code.lower()}.pdf", 60, 50)
    if status == "done":
        store.finish(code, Extraction(obligations=list(obligations)))
    elif status == "failed":
        store.fail(code, "model down")
    return record


@pytest.fixture
def world():
    regulations = MemoryRegulationStore()
    return regulations, TestClient(create_app(regulation_store=regulations))


def screen(client, headers=CISO):
    response = client.get("/internal/v1/conflicts", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def pair(body, pair_id):
    return next(p for p in body["pairs"] if p["pair_id"] == pair_id)


def decide(client, pair_id, decision="conflict", reason="Both quotes read; they differ.", headers=CISO):
    return client.post(f"/internal/v1/conflicts/{pair_id}/decision", headers=headers,
                       json={"decision": decision, "reason": reason})


# --- reading ------------------------------------------------------------------------------------------------------

def test_nothing_uploaded_lists_the_candidates_and_says_what_is_missing(world):
    _, client = world
    body = screen(client)
    assert [p["pair_id"] for p in body["pairs"]] == PAIRS
    assert body["counts"] == {"conflict": 0, "no_conflict": 0, "unsure": 0, "undecided": 5}
    first = pair(body, "CAND-REPORT-DUTY")
    assert first["ready"] is False and first["decision"] is None
    assert [(s["regulation"], s["status"]) for s in first["sides"]] == [("GDPR", "not_uploaded"),
                                                                        ("PDPL", "not_uploaded")]
    assert "Upload GDPR" in first["sides"][0]["note"] and "does not decide" in body["note"]


def test_both_uploaded_shows_both_checked_quotes_with_document_page_and_article(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    upload(regulations, "PDPL", PDPL)
    first = pair(screen(client), "CAND-REPORT-DUTY")
    assert first["ready"] is True
    gdpr, pdpl = first["sides"]
    assert (gdpr["document"], gdpr["article"], gdpr["status"]) == ("gdpr.pdf", "Article 33", "ok")
    assert [(o["clause_id"], o["page_start"], o["quote"]) for o in gdpr["obligations"]] == [
        ("Article 33", 52, "quote from gdpr 33")]
    assert [o["quote"] for o in pdpl["obligations"]] == ["the law's own article seven"]   # not the promulgation one
    assert pdpl["obligations"][0]["page_start"] == 11


def test_two_candidates_may_read_the_same_pdpl_article(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    upload(regulations, "PDPL", PDPL)
    body = screen(client)
    for pair_id in ("CAND-REPORT-DUTY", "CAND-TELL-PEOPLE"):
        assert pair(body, pair_id)["sides"][1]["obligations"][0]["quote"] == "the law's own article seven"


@pytest.mark.parametrize("status,expected", [("processing", "processing"), ("failed", "failed")])
def test_a_regulation_that_is_not_done_blocks_its_side(world, status, expected):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    upload(regulations, "PDPL", [], status=status)
    side = pair(screen(client), "CAND-REPORT-DUTY")["sides"][1]
    assert side["status"] == expected and side["obligations"] == []
    assert ("model down" in side["note"]) == (status == "failed")


def test_an_article_with_no_kept_obligation_says_so(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    upload(regulations, "PDPL", [PDPL[0], PDPL[1]])          # nothing from Article 14
    pair_ = pair(screen(client), "CAND-STORE-ABROAD")
    assert pair_["sides"][1]["status"] == "no_obligation" and "Article 14" in pair_["sides"][1]["note"]
    assert pair_["ready"] is False


def test_only_the_console_may_read(world):
    _, client = world
    assert client.get("/internal/v1/conflicts").status_code == 401
    assert client.get("/internal/v1/conflicts", headers=RED).status_code == 403
    assert client.get("/internal/v1/conflicts", headers=BLUE).status_code == 403
    assert screen(client, ANALYST)["pairs"]                  # a reader role may read


# --- deciding -----------------------------------------------------------------------------------------------------

def ready(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    upload(regulations, "PDPL", PDPL)
    return regulations, client


def test_a_decision_is_recorded_with_who_when_and_why(world):
    _, client = ready(world)
    response = decide(client, "CAND-STORE-ABROAD", "conflict", "  The PDPL needs a licence; GDPR does not.  ")
    assert response.status_code == 201
    body = screen(client)
    saved = pair(body, "CAND-STORE-ABROAD")["decision"]
    assert (saved["decision"], saved["decided_by"], saved["role"]) == ("conflict", "c.owner", "ciso")
    assert saved["reason"] == "The PDPL needs a licence; GDPR does not." and saved["stale"] is False
    assert body["counts"] == {"conflict": 1, "no_conflict": 0, "unsure": 0, "undecided": 4}
    assert pair(body, "CAND-ERASURE")["decision"] is None            # other candidates stay undecided


def test_the_newest_decision_counts_and_the_old_ones_are_kept(world):
    _, client = ready(world)
    decide(client, "CAND-ERASURE", "unsure", "Need the executive regulations first.")
    decide(client, "CAND-ERASURE", "no_conflict", "Read again: both erase when the purpose ends.")
    body = screen(client)
    item = pair(body, "CAND-ERASURE")
    assert item["decision"]["decision"] == "no_conflict" and item["decisions_made"] == 2
    assert body["counts"]["unsure"] == 0 and body["counts"]["no_conflict"] == 1


def test_a_decision_goes_stale_when_a_regulation_is_uploaded_again(world):
    regulations, client = ready(world)
    decide(client, "CAND-REPORT-DUTY")
    upload(regulations, "PDPL", PDPL).uploaded_at = "2099-01-01T00:00:00.000Z"   # a new upload of the PDPL
    item = pair(screen(client), "CAND-REPORT-DUTY")
    assert item["decision"]["decision"] == "conflict" and item["decision"]["stale"] is True


def test_no_decision_without_both_quotes(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)                                  # PDPL missing
    response = decide(client, "CAND-REPORT-DUTY")
    assert response.status_code == 409 and "PDPL (not_uploaded)" in response.json()["detail"]
    assert screen(client)["counts"]["undecided"] == 5


@pytest.mark.parametrize("decision,reason,status", [
    ("maybe", "A long enough reason.", 422), ("", "A long enough reason.", 422),
    ("conflict", "too short", 422), ("conflict", "   padded   ", 422), ("conflict", "", 422),
    ("conflict", "x" * 1001, 422)])
def test_bad_decisions_are_refused_and_nothing_is_saved(world, decision, reason, status):
    _, client = ready(world)
    assert decide(client, "CAND-ERASURE", decision, reason).status_code == status
    assert screen(client)["counts"]["undecided"] == 5


def test_a_reason_of_exactly_ten_characters_is_accepted(world):
    _, client = ready(world)
    assert decide(client, "CAND-ERASURE", "unsure", "1234567890").status_code == 201


def test_unknown_candidate_and_missing_fields(world):
    _, client = ready(world)
    assert decide(client, "CAND-INVENTED").status_code == 404
    response = client.post("/internal/v1/conflicts/CAND-ERASURE/decision", headers=CISO, json={"decision": "conflict"})
    assert response.status_code == 422


@pytest.mark.parametrize("headers,status", [(ANALYST, 403), (CISO | {"X-TRIAD-Role": "red_operator"}, 403),
                                            (RED, 403), (BLUE, 403), ({}, 401)])
def test_only_ciso_and_admin_may_decide(world, headers, status):
    _, client = ready(world)
    assert decide(client, "CAND-ERASURE", headers=headers).status_code == status
    assert screen(client)["counts"]["undecided"] == 5


def test_admin_may_decide(world):
    _, client = ready(world)
    assert decide(client, "CAND-ERASURE", headers=CISO | {"X-TRIAD-Role": "admin"}).status_code == 201


# --- the candidates file ------------------------------------------------------------------------------------------

def test_the_real_file_has_four_pairs_and_no_law_text():
    pairs = load_candidates()
    assert [p["id"] for p in pairs] == PAIRS
    text = default_candidates_path().read_text(encoding="utf-8")
    assert "shall" not in text and "within seventy-two hours" not in text      # D-015: article numbers only


def write(tmp_path: Path, pairs: list) -> Path:
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"pairs": pairs}), encoding="utf-8")
    return path


GOOD = {"id": "C1", "topic": "t", "why": "w", "sides": [
    {"regulation": "GDPR", "article": "Article 1", "page_from": 1}, {"regulation": "PDPL", "article": "Article 2",
                                                                      "page_from": 1}]}


def test_a_good_pair_loads(tmp_path):
    assert load_candidates(write(tmp_path, [GOOD]))[0]["id"] == "C1"


@pytest.mark.parametrize("change", [
    {"id": ""}, {"topic": ""}, {"why": ""}, {"sides": [GOOD["sides"][0]]},
    {"sides": [GOOD["sides"][0], GOOD["sides"][0]]},                        # both sides the same regulation
    {"sides": [GOOD["sides"][0], GOOD["sides"][1] | {"page_from": "5"}]},   # page_from must be an integer
    {"sides": [GOOD["sides"][0], {k: v for k, v in GOOD["sides"][1].items() if k != "article"}]},
    {"sides": [GOOD["sides"][0], GOOD["sides"][1] | {"regulation": ""}]}])
def test_a_bad_pair_stops_the_load(tmp_path, change):
    with pytest.raises(ValueError, match="conflict_candidates.yaml"):
        load_candidates(write(tmp_path, [GOOD | change]))


def test_a_duplicate_id_stops_the_load(tmp_path):
    with pytest.raises(ValueError, match="duplicate id"):
        load_candidates(write(tmp_path, [GOOD, GOOD]))


def test_the_saudi_transfer_candidate_is_ready_once_both_laws_are_uploaded(world):
    regulations, client = world
    upload(regulations, "GDPR", GDPR)
    assert pair(screen(client), "CAND-TRANSFER-KSA")["ready"] is False
    upload(regulations, "SAPDPL", [obl("SAPDPL", 1, "Article 29", 11, "quote from saudi 29")])
    item = pair(screen(client), "CAND-TRANSFER-KSA")
    assert item["ready"] is True and item["decision"] is None
    assert item["sides"][1]["obligations"][0]["quote"] == "quote from saudi 29"
