"""The gold set scorer (G-08). A fake model and a tiny synthetic KB: never the real files, never a real model."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest
from grc import gold, gold_score
from grc.mapping.controls import Control

from triad_common.llm import LLMConfigError, LLMOutputError

pytestmark = pytest.mark.unit

QUOTE = "the controller shall protect the personal data"
CLAUSES = {
    f"K-{n}": {"clause_id": f"K-{n}", "standard": "TEST", "ref": f"Art. {n}", "title": f"Clause {n}",
               "text": f"Under rule {n}, {QUOTE} at all times.", "text_type": "official", "source_url": "http://x"}
    for n in range(1, 7)
}
CONTROLS = [Control(cid, f"Control {cid}", "Protects stored personal data with access rules.", "preventive", "it",
                    "implemented", ("A-1",), "log", {"GDPR": ("Art. 32",)}) for cid in ("CTL-AA-01", "CTL-AA-02")]
WHY = "This control limits who can read the stored data."


def link(control_id="CTL-AA-01", relation="partially_overlapping", quote=QUOTE):
    return {"control_id": control_id, "relation": relation, "rationale": WHY, "obligation_quote": quote,
            "control_quote": "stored personal data"}


ANSWERS = {
    "K-1": {"links": [link()], "no_control_rationale": ""},                              # right link, right type
    "K-2": {"links": [link(relation="equivalent")], "no_control_rationale": ""},         # right link, wrong type
    "K-3": {"links": [link(quote="words that are not there"), link("CTL-AA-02")],
            "no_control_rationale": ""},                                                 # gold link refused
    "K-4": {"links": [], "no_control_rationale": "No control here is about this duty."},
    "K-5": LLMOutputError("fake-model: no valid output after 3 attempts", "", 3),
    "K-6": {"links": [link()], "no_control_rationale": ""},                              # a link nobody wanted
}


class FakeLLM:
    def __init__(self, answers=ANSWERS):
        self.answers, self.calls = answers, []

    def complete_json(self, **kwargs):
        self.calls.append(kwargs)
        answer = self.answers[json.loads(kwargs["user"])["obligation"]["id"]]
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(data=answer, model="fake-model")


def pair(number, ref, expected=None, none=False, control="CTL-AA-01", conflict=None, mark="SECRET"):
    return {"id": f"GM-{number:02d}", "requirement_ref": ref, "control_id": control, "expected_type": expected,
            "expected_no_mapping": none, "conflict_with": conflict, "rationale": f"{mark} rationale",
            "labelled_by": f"{mark} person", "notes": f"{mark} note"}


PAIRS = [
    pair(1, "K-1", "partial"),
    pair(2, "K-2", "partial", conflict="K-4"),
    pair(3, "K-3", "overlapping"),
    pair(4, "K-4", "framework-specific"),
    pair(5, "K-5", "partial"),
    pair(6, "K-6", none=True),
    pair(7, "K-1", none=True, control="CTL-AA-02"),                     # the same requirement as GM-01
]


def score(pairs=PAIRS, llm=None):
    run = gold_score.run_engine(pairs, CLAUSES, CONTROLS, llm or FakeLLM())
    return run, [gold_score.score_pair(p, run) for p in pairs]


def test_each_pair_is_compared_with_its_label():
    run, rows = score()
    got = [(r["link"], r["engine"], r["type_ok"], r["result"]) for r in rows]
    assert got == [
        ("yes", "partial", "yes", "correct"),
        ("yes", "equivalent", "no", "wrong"),
        ("no", "-", "-", "wrong"),
        ("no", "framework-specific", "yes", "correct"),
        ("error", "-", "-", "not scored"),
        ("yes", "partial", "-", "wrong"),
        ("no", "-", "-", "correct"),
    ]
    assert "refused: obligation_quote is not copied word for word" in rows[2]["note"]
    assert rows[2]["others"] == "CTL-AA-02"
    assert [r["conflict"] for r in rows][:2] == ["-", "not measured"]
    assert list(run.errors) == ["K-5"] and "no valid output" in run.errors["K-5"]


def test_errors_are_counted_apart_from_wrong_answers():
    _, rows = score()
    assert dict(gold_score.summary(rows)) == {
        "Pairs scored": "6 of 7",
        "Pairs not scored (model call failed)": "1",
        "Link found, where a link is expected": "2 of 3",
        "Type correct, of the links found": "1 of 2",
        "Link and type correct, where a link is expected": "1 of 3",
        "No link, where no mapping is expected": "1 of 2",
        "Framework-specific correct": "1 of 1",
        "Conflict detection": "not measured (the mapping engine has no conflict relation)",
    }


def test_the_model_never_sees_a_label():
    llm, other = FakeLLM(), FakeLLM()
    score(llm=llm)
    changed = [pair(n, p["requirement_ref"], "equivalent", control="CTL-AA-02", conflict="K-2", mark="OTHER")
               for n, p in enumerate(PAIRS, 1)]
    score(changed, other)
    assert llm.calls == other.calls                     # the labels change nothing that is sent
    assert len(llm.calls) == 6                          # one call per requirement, not per pair
    sent = json.dumps(llm.calls)
    assert not [word for word in ("SECRET", "GM-", "expected", "conflict_with") if word in sent]
    assert set(json.loads(llm.calls[0]["user"])) == {"obligation", "controls"}
    assert {c["data_class"] for c in llm.calls} == {"lab"}


def test_a_wrong_setup_stops_the_run():
    broken = dict(ANSWERS, **{"K-1": LLMConfigError("No model set for role 'grc'")})
    with pytest.raises(LLMConfigError):
        score(llm=FakeLLM(broken))


def test_main_writes_the_table(tmp_path, monkeypatch):
    out = tmp_path / "new" / "score.md"
    setup(tmp_path, monkeypatch, problems=[])
    assert gold_score.main(["--file", str(tmp_path / "gold.yaml"), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "| model | fake-model |" in text and "| Pairs scored | 6 of 7 |" in text
    assert text.count("| GM-") == len(PAIRS)
    assert "## Refused proposals" in text and "| K-3 | CTL-AA-01 |" in text
    assert "| K-5 | LLMOutputError:" in text and "SECRET" not in text


def test_main_refuses_an_unfinished_gold_file_without_calling_the_model(tmp_path, monkeypatch, capsys):
    llm = setup(tmp_path, monkeypatch, problems=["GM-01: not labelled"])
    assert gold_score.main(["--file", str(tmp_path / "gold.yaml"), "--out", str(tmp_path / "s.md")]) == 2
    assert "not labelled" in capsys.readouterr().err
    assert not llm.calls and not (tmp_path / "s.md").exists()


def test_the_file_hash_ignores_line_endings(tmp_path):
    (tmp_path / "lf").write_bytes(b"pairs:\n- id: GM-01\n")
    (tmp_path / "crlf").write_bytes(b"pairs:\r\n- id: GM-01\r\n")
    assert gold_score.file_sha256(tmp_path / "lf") == gold_score.file_sha256(tmp_path / "crlf")
    assert gold_score.file_sha256(tmp_path / "lf") == hashlib.sha256(b"pairs:\n- id: GM-01\n").hexdigest()


def setup(tmp_path, monkeypatch, problems) -> FakeLLM:
    (tmp_path / "gold.yaml").write_text(json.dumps({"pairs": PAIRS}), encoding="utf-8")   # JSON is valid YAML
    llm = FakeLLM()
    monkeypatch.setattr(gold, "load_clauses", lambda: CLAUSES)
    monkeypatch.setattr(gold, "load_controls", lambda: {})
    monkeypatch.setattr(gold, "check_pairs", lambda *args, **kwargs: (problems, 0))
    monkeypatch.setattr(gold_score, "load_controls", lambda: CONTROLS)
    monkeypatch.setattr(gold_score, "default_llm", lambda: (llm, {"provider": "fake"}))
    return llm
