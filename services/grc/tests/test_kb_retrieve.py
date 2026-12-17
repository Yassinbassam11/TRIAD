"""retrieve(): ranking, filters, best row wins, stale index (fake embedder, no Ollama)."""

import pytest
from grc.kb import retrieve as retrieve_module
from grc.kb.retrieve import Hit, retrieve
from grc.kb.store import DEFAULT_MODEL, IndexNotFoundError, KBIndexError, StaleIndexError, build_index, save_index
from kb_testkit import fake_embedder, make_clause, sample_clauses, write_standards

pytestmark = pytest.mark.unit

MODEL = "nomic-embed-text"


@pytest.fixture(autouse=True)
def _clear_cache():
    retrieve_module._CACHE.clear()


@pytest.fixture
def kb(tmp_path):
    standards, index_dir = tmp_path / "standards", tmp_path / "index"
    clauses = sample_clauses()
    write_standards(standards, clauses)
    save_index(build_index(clauses, fake_embedder(), model=MODEL, progress=lambda _m: None), index_dir)
    return {"standards_dir": standards, "index_dir": index_dir, "embedder": fake_embedder(), "model": MODEL}


def test_best_clause_first_and_hit_has_all_fields(kb):
    hits = retrieve("least privilege authorized accesses", **kb)
    assert hits[0].clause_id == "NIST-AC-6"
    first = hits[0]
    assert isinstance(first, Hit)
    assert (first.standard, first.ref, first.title) == ("NIST_SP_800_53_R5", "AC-6", "Least Privilege")
    assert first.text.startswith("Employ the principle") and first.text_type == "official"
    assert first.source_url == "https://example.org/source" and -1.0 <= first.score <= 1.0


def test_scores_go_down_and_k_limits_the_list(kb):
    hits = retrieve("personal data encryption", k=2, **kb)
    assert len(hits) == 2 and hits[0].score >= hits[1].score
    assert len(retrieve("personal data", k=10, **kb)) == 3  # only 3 clauses exist


def test_standards_filter(kb):
    hits = retrieve("personal data", standards=["NIST_SP_800_53_R5"], **kb)
    assert [h.clause_id for h in hits] == ["NIST-AC-6"]
    both = retrieve("personal data", standards={"GDPR", "EG_PDPL_151_2020"}, **kb)
    assert {h.standard for h in both} == {"GDPR", "EG_PDPL_151_2020"}


def test_unknown_standard_is_an_error_not_an_empty_answer(kb):
    with pytest.raises(ValueError, match="unknown standard"):
        retrieve("personal data", standards=["GDPR_2"], **kb)


def test_arabic_question_matches_the_arabic_row_and_the_clause_appears_once(kb):
    hits = retrieve("محو البيانات الشخصية", **kb)
    assert hits[0].clause_id == "EG-PDPL-Art7"
    assert hits[0].text.startswith("The data controller")  # English text is returned
    assert [h.clause_id for h in hits].count("EG-PDPL-Art7") == 1
    english = retrieve("controller must delete personal data purpose ended", **kb)
    assert english[0].clause_id == "EG-PDPL-Art7"


def test_query_prefix_is_applied_when_the_index_uses_prefixes(tmp_path):
    standards, index_dir = tmp_path / "standards", tmp_path / "index"
    clauses = sample_clauses()
    write_standards(standards, clauses)
    save_index(
        build_index(clauses, fake_embedder(), model=MODEL, prefix_mode="nomic", progress=lambda _m: None), index_dir
    )
    seen: list[list[str]] = []
    retrieve(
        "least privilege",
        standards_dir=standards,
        index_dir=index_dir,
        embedder=fake_embedder(seen),
        model=MODEL,
        prefix_mode="nomic",
    )
    assert seen == [["search_query: least privilege"]]
    with pytest.raises(IndexNotFoundError):  # an index built with prefixes is not the one without
        retrieve("least privilege", standards_dir=standards, index_dir=index_dir, embedder=fake_embedder(), model=MODEL)


def test_changed_standards_make_the_index_stale(kb):
    retrieve("personal data", **kb)  # works and fills the cache
    changed = [
        *sample_clauses()[:2],
        make_clause("EG-PDPL-Art7", "A different text for this clause, long enough.", standard="EG_PDPL_151_2020"),
    ]
    write_standards(kb["standards_dir"], changed)
    with pytest.raises(StaleIndexError, match="Rebuild"):
        retrieve("personal data", **kb)


def test_missing_index_says_how_to_build_it(tmp_path):
    write_standards(tmp_path / "standards", sample_clauses())
    with pytest.raises(IndexNotFoundError, match="build_index"):
        retrieve(
            "x",
            standards_dir=tmp_path / "standards",
            index_dir=tmp_path / "none",
            embedder=fake_embedder(),
            model=MODEL,
        )


def test_default_model_is_nomic_until_d006_changes(tmp_path, monkeypatch):
    """D-006 is still Proposed: with no EMBEDDING_MODEL the code uses nomic-embed-text (768), not qwen3 (1024)."""
    monkeypatch.delenv("EMBEDDING_MODEL", raising=False)
    standards, index_dir = tmp_path / "standards", tmp_path / "index"
    clauses = sample_clauses()
    write_standards(standards, clauses)
    save_index(build_index(clauses, fake_embedder(), model="nomic-embed-text", progress=lambda _m: None), index_dir)
    assert DEFAULT_MODEL == "nomic-embed-text"
    hits = retrieve("least privilege", standards_dir=standards, index_dir=index_dir, embedder=fake_embedder())
    assert hits[0].clause_id == "NIST-AC-6"


def test_embedding_model_setting_selects_the_model_and_only_it(tmp_path, monkeypatch):
    """qwen3 is chosen by EMBEDDING_MODEL (or model=), never by the code default. Its index must exist."""
    standards, index_dir = tmp_path / "standards", tmp_path / "index"
    clauses = sample_clauses()
    write_standards(standards, clauses)
    save_index(build_index(clauses, fake_embedder(), model="qwen3-embedding:0.6b", progress=lambda _m: None), index_dir)
    monkeypatch.setenv("EMBEDDING_MODEL", "qwen3-embedding:0.6b")
    hits = retrieve("least privilege", standards_dir=standards, index_dir=index_dir, embedder=fake_embedder())
    assert hits[0].clause_id == "NIST-AC-6"
    monkeypatch.delenv("EMBEDDING_MODEL")
    with pytest.raises(IndexNotFoundError):   # no nomic index here: the default did not silently become qwen3
        retrieve("least privilege", standards_dir=standards, index_dir=index_dir, embedder=fake_embedder())


def test_embedder_with_another_vector_size_is_an_error(kb):
    kb["embedder"] = lambda texts: type("E", (), {"vectors": [[1.0, 0.0, 0.0]], "prompt_tokens": None})()
    with pytest.raises(KBIndexError, match="another embedding model"):
        retrieve("least privilege", **kb)


@pytest.mark.parametrize("question, k", [("", 5), ("   ", 5), ("ok", 0)])
def test_bad_arguments(kb, question, k):
    with pytest.raises(ValueError):
        retrieve(question, k=k, **kb)
