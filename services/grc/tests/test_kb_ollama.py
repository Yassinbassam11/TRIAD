"""Plumbing test with a real Ollama. Skipped when Ollama is down or the model is not pulled.

It does not measure retrieval quality (that is the 10-question comparison, run separately).
"""

import json
import urllib.request

import pytest
from grc.kb.embedder import ollama_embedder
from grc.kb.retrieve import retrieve
from grc.kb.store import build_index, data_dir, load_clauses, save_index
from kb_testkit import write_standards

pytestmark = pytest.mark.integration

MODEL = "nomic-embed-text"
BASE = "http://localhost:11434"


def _ollama_has(model: str) -> bool:
    try:
        with urllib.request.urlopen(f"{BASE}/api/tags", timeout=3) as resp:  # noqa: S310  # fixed local URL
            names = [m["name"] for m in json.load(resp)["models"]]
    except (OSError, ValueError, KeyError):
        return False
    return any(n == model or n.startswith(model + ":") for n in names)


@pytest.fixture(scope="module")
def embedder():
    if not _ollama_has(MODEL):
        pytest.skip(f"Ollama is not running or {MODEL} is not pulled")
    return ollama_embedder(MODEL, data_class="public")


def test_server_reports_vector_size_and_token_count(embedder):
    result = embedder(["Employ the principle of least privilege.", "Security of processing"])
    assert len(result.vectors) == 2 and len(result.vectors[0]) == 768
    assert result.prompt_tokens is not None and 0 < result.prompt_tokens < 2048


def test_small_index_builds_and_retrieves(embedder, tmp_path):
    wanted = {"NIST-AC-6", "GDPR-Art5(2)", "ISO27001-A.5.1"}
    clauses = [c for c in load_clauses(data_dir() / "standards") if c.clause_id in wanted]
    assert len(clauses) == 3
    write_standards(tmp_path / "standards", clauses)  # a small knowledge base of 3 real clauses
    index = build_index(clauses, embedder, model=MODEL, progress=lambda _m: None)
    save_index(index, tmp_path / "index")
    assert index.meta["dim"] == 768 and index.meta["n_rows"] == 3
    hits = retrieve(
        "Give each user only the access rights needed for the job",
        k=3,
        model=MODEL,
        embedder=embedder,
        index_dir=tmp_path / "index",
        standards_dir=tmp_path / "standards",
    )
    assert len(hits) == 3 and hits[0].score >= hits[1].score >= hits[2].score
    assert hits[0].clause_id == "NIST-AC-6"
