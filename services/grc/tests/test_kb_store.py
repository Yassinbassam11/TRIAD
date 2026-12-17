"""Index store: rows, split rule, hash, build guard, save/load (fake embedder, no Ollama)."""

import json

import numpy as np
import pytest
from grc.kb import store
from grc.kb.embedder import Embedding
from grc.kb.store import (
    MAX_ROW_TOKENS,
    IndexNotFoundError,
    KBIndexError,
    StaleIndexError,
    TruncationError,
    build_index,
    clause_hash,
    est_tokens,
    load_clauses,
    load_index,
    make_rows,
    ratios_for,
    save_index,
)
from kb_testkit import fake_embedder, make_clause, sample_clauses

pytestmark = pytest.mark.unit

MODEL = "nomic-embed-text"


def _sentences(n: int, kind: str = "en") -> str:
    word = "alpha" if kind == "en" else "كلمة"
    return " ".join(f"Sentence {i} has some {word} words in it." for i in range(n))


def test_english_row_for_every_clause_and_arabic_row_only_with_text_ar():
    rows = make_rows(sample_clauses(), MODEL)
    assert [(r.clause_id, r.kind) for r in rows] == [
        ("GDPR-Art32", "en"),
        ("NIST-AC-6", "en"),
        ("EG-PDPL-Art7", "en"),
        ("EG-PDPL-Art7", "ar"),
    ]


def test_row_text_has_ref_and_title_header_and_arabic_row_is_separate():
    rows = make_rows(sample_clauses(), MODEL)
    english, arabic = rows[2], rows[3]
    assert english.text.startswith("Art. 7 Erasure\n") and "delete personal data" in english.text
    assert arabic.text.startswith("Art. 7 Erasure\n") and "محو" in arabic.text and "delete" not in arabic.text


def test_long_text_is_split_with_overlap_and_header_on_every_chunk():
    clause = make_clause("GDPR-Art99", _sentences(120), title="Long", ref="Art. 99")  # about 4800 characters
    rows = make_rows([clause], MODEL)
    assert len(rows) > 1 and [r.chunk for r in rows] == list(range(len(rows)))
    ratios = ratios_for(MODEL)
    assert all(r.text.startswith("Art. 99 Long\n") for r in rows)
    assert all(est_tokens(r.text, "en", ratios) <= MAX_ROW_TOKENS for r in rows)
    for first, second in zip(rows, rows[1:], strict=False):  # last sentence of a chunk starts the next one
        last_sentence = first.text.split(". ")[-1].rstrip(".")
        assert last_sentence in second.text.split("\n", 1)[1][: len(last_sentence) + 5]
    joined = " ".join(r.text for r in rows)
    assert all(f"Sentence {i} has" in joined for i in range(120))  # nothing was dropped


def test_arabic_is_split_sooner_than_english_of_the_same_length():
    english = make_clause("GDPR-Art1", "word " * 260)  # 1300 characters: about 364 tokens, one row
    arabic_text = ("كلمة " * 130) + ". " + ("كلمة " * 130)  # about 1300 characters: about 1170 tokens by our estimate
    arabic = make_clause(
        "EG-PDPL-Art1", "short english text for the row", standard="EG_PDPL_151_2020", text_ar=arabic_text
    )
    assert len(make_rows([english], MODEL)) == 1
    assert [r.kind for r in make_rows([arabic], MODEL)].count("ar") > 1


def test_text_without_sentence_ends_is_cut_hard():
    rows = make_rows([make_clause("GDPR-Art2", "x" * 6000)], MODEL)  # one 6000-character word
    assert len(rows) > 1
    assert all(est_tokens(r.text, "en", ratios_for(MODEL)) <= MAX_ROW_TOKENS for r in rows)


def test_hash_changes_with_content_but_not_with_order():
    clauses = sample_clauses()
    assert clause_hash(clauses) == clause_hash(list(reversed(clauses)))
    changed = [*clauses[:2], make_clause("EG-PDPL-Art7", "A different text for this clause, long enough.")]
    assert clause_hash(changed) != clause_hash(clauses)


def test_build_save_load_round_trip(tmp_path):
    seen: list[list[str]] = []
    clauses = sample_clauses()
    index = build_index(clauses, fake_embedder(seen), model=MODEL, progress=lambda _m: None)
    assert index.vectors.shape == (4, 64) and index.vectors.dtype == np.float32
    assert np.allclose(np.linalg.norm(index.vectors, axis=1), 1.0, atol=1e-5)
    assert all(len(call) <= 32 for call in seen)
    npz, js = save_index(index, tmp_path)
    assert npz.name == "nomic-embed-text.none.npz" and js.exists()
    meta = json.loads(js.read_text(encoding="utf-8"))
    assert meta["dim"] == 64 and meta["n_rows"] == 4 and meta["clause_hash"] == clause_hash(clauses)
    assert meta["model_limit_tokens"] == {"measured_in_ollama": 2048, "ollama_show": 2048}
    assert meta["recipe"]["max_row_tokens"] == 1000 and "sentence" in meta["recipe"]["split_rule"]
    assert meta["recipe"]["tokens_per_char_estimate"] == {"en": 0.28, "ar": 0.90}
    loaded = load_index(tmp_path, MODEL, "none", clauses)
    assert np.array_equal(loaded.vectors, index.vectors) and loaded.clause_ids == index.clause_ids
    assert loaded.kinds == ["en", "en", "en", "ar"]


def test_batches_have_at_most_32_texts():
    seen: list[list[str]] = []
    clauses = [make_clause(f"GDPR-Art{i}", f"Clause number {i} says something useful here.") for i in range(70)]
    build_index(clauses, fake_embedder(seen), model=MODEL, progress=lambda _m: None)
    assert [len(c) for c in seen] == [32, 32, 6]


def test_qwen3_limit_is_the_measured_one():
    index = build_index(sample_clauses(), fake_embedder(), model="qwen3-embedding:0.6b", progress=lambda _m: None)
    assert index.meta["model_limit_tokens"] == {"measured_in_ollama": 4090, "ollama_show": 32768}


def test_unknown_model_needs_a_limit():
    with pytest.raises(KBIndexError, match="limit"):
        build_index(sample_clauses(), fake_embedder(), model="other-model", progress=lambda _m: None)
    index = build_index(
        sample_clauses(), fake_embedder(), model="other-model", limit_tokens=512, progress=lambda _m: None
    )
    assert index.meta["recipe"]["tokens_per_char_estimate"] == {"en": 0.35, "ar": 1.0}  # careful default


def test_prefix_mode_is_applied_and_recorded(tmp_path):
    seen: list[list[str]] = []
    index = build_index(
        sample_clauses(), fake_embedder(seen), model=MODEL, prefix_mode="nomic", progress=lambda _m: None
    )
    assert all(t.startswith("search_document: ") for call in seen for t in call)
    assert index.meta["recipe"]["doc_prefix"] == "search_document: "
    assert index.meta["recipe"]["query_prefix"] == "search_query: "
    npz, _ = save_index(index, tmp_path)
    assert npz.name == "nomic-embed-text.nomic.npz"


def test_build_fails_when_the_server_reports_the_limit_for_one_row():
    long_clause = make_clause("GDPR-Art5", _sentences(60))  # about 2500 characters: a row that is sent alone
    with pytest.raises(TruncationError, match="limit"):
        build_index([long_clause], fake_embedder(tokens=2048), model=MODEL, progress=lambda _m: None)


def test_build_fails_when_our_length_estimate_is_far_too_low():
    with pytest.raises(TruncationError, match="estimate"):
        build_index(sample_clauses(), fake_embedder(tokens=100000), model=MODEL, progress=lambda _m: None)


def test_build_fails_when_embedder_returns_wrong_number_of_vectors():
    def broken(texts):
        return Embedding([[1.0, 0.0]], None)

    with pytest.raises(KBIndexError, match="vectors"):
        build_index(sample_clauses(), broken, model=MODEL, progress=lambda _m: None)


def test_missing_index_stale_clauses_stale_recipe_and_wrong_model(tmp_path):
    clauses = sample_clauses()
    with pytest.raises(IndexNotFoundError, match="build_index"):
        load_index(tmp_path, MODEL, "none", clauses)
    _, js = save_index(build_index(clauses, fake_embedder(), model=MODEL, progress=lambda _m: None), tmp_path)

    changed = [*clauses[:2], make_clause("EG-PDPL-Art7", "A different text for this clause, long enough.")]
    with pytest.raises(StaleIndexError, match="data/standards changed"):
        load_index(tmp_path, MODEL, "none", changed)

    meta = json.loads(js.read_text(encoding="utf-8"))
    meta["recipe"]["max_row_tokens"] = 500
    js.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(StaleIndexError, match="recipe"):
        load_index(tmp_path, MODEL, "none", clauses)

    meta["recipe"]["max_row_tokens"] = 1000
    meta["model"] = "something-else"
    js.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(StaleIndexError, match="something-else"):
        load_index(tmp_path, MODEL, "none", clauses)


def test_vector_size_that_does_not_match_the_record_is_stale(tmp_path):
    clauses = sample_clauses()
    _, js = save_index(build_index(clauses, fake_embedder(), model=MODEL, progress=lambda _m: None), tmp_path)
    meta = json.loads(js.read_text(encoding="utf-8"))
    meta["dim"] = 768
    js.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(StaleIndexError, match="Vector size"):
        load_index(tmp_path, MODEL, "none", clauses)


def test_real_standards_fit_the_row_cap_for_both_models():
    clauses = load_clauses(store.data_dir() / "standards")
    assert len({c.clause_id for c in clauses}) == len(clauses) >= 335
    with_arabic = sum(1 for c in clauses if c.text_ar)
    for model in ("nomic-embed-text", "qwen3-embedding:0.6b"):
        ratios = ratios_for(model)
        rows = make_rows(clauses, model)
        assert len(rows) >= len(clauses) + with_arabic
        assert {r.clause_id for r in rows} == {c.clause_id for c in clauses}
        assert all(est_tokens(r.text, r.kind, ratios) <= MAX_ROW_TOKENS for r in rows)


@pytest.mark.parametrize("code_file", ["/app/grc/kb/store.py", "/a/b/c/d/e/grc/kb/store.py"])
def test_data_dir_without_a_repo_layout_says_to_set_grc_data_dir(monkeypatch, code_file):
    monkeypatch.delenv("GRC_DATA_DIR", raising=False)
    monkeypatch.setattr(store, "__file__", code_file)  # like the container: no data/ folder around the code
    with pytest.raises(KBIndexError, match="data/standards was not found.*GRC_DATA_DIR"):
        store.data_dir()


def test_data_dir_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("GRC_DATA_DIR", str(tmp_path))
    with pytest.raises(KBIndexError, match="GRC_DATA_DIR"):
        store.data_dir()  # no standards/ in it
    (tmp_path / "standards").mkdir()
    assert store.data_dir() == tmp_path
