"""Tests for the gold set tool (G-08): a tiny synthetic KB and control list, never the real files."""
from __future__ import annotations

import copy

import pytest
import yaml
from grc import gold

CLAUSES = {
    f"K-{n}": {"clause_id": f"K-{n}", "standard": "TEST", "ref": f"Art. {n}", "title": f"Clause {n}",
               "text": f"Text {n}.", "text_type": "summary" if n == 1 else "official", "source_url": "http://x"}
    for n in range(1, 4)
}
CONTROLS = {
    "CTL-AA-01": {"control_id": "CTL-AA-01", "name": "Control A", "description": "Does A.", "status": "implemented"}
}


def make_pairs(labelled: bool = False) -> list[dict]:
    pairs = []
    for i in range(1, gold.PAIR_COUNT + 1):
        pair = {
            "id": f"GM-{i:02d}", "requirement_ref": "K-1", "control_id": "CTL-AA-01", "expected_type": None,
            "expected_no_mapping": None, "conflict_with": "K-2" if i == 1 else None,
            "rationale": "", "labelled_by": "", "notes": "",
        }
        if labelled:
            pair.update(expected_type="partial", rationale="because", labelled_by="Ganna")
        pairs.append(pair)
    return pairs


def problems(pairs, complete=False):
    return gold.check_pairs(pairs, CLAUSES, CONTROLS, complete=complete)[0]


@pytest.mark.unit
def test_valid_file_passes_and_counts_unlabelled():
    found, unlabelled = gold.check_pairs(make_pairs(), CLAUSES, CONTROLS)
    assert found == []
    assert unlabelled == 20


@pytest.mark.unit
def test_unknown_requirement_and_control_fail():
    pairs = make_pairs()
    pairs[3]["requirement_ref"] = "K-99"
    pairs[4]["control_id"] = "CTL-ZZ-99"
    found = problems(pairs)
    assert any("GM-04" in p and "not in the KB" in p for p in found)
    assert any("GM-05" in p and "controls.yaml" in p for p in found)


@pytest.mark.unit
def test_duplicate_id_fails():
    pairs = make_pairs()
    pairs[5]["id"] = "GM-01"
    assert any("duplicate id" in p for p in problems(pairs))


@pytest.mark.unit
def test_wrong_count_fails():
    assert any("expected 20 pairs" in p for p in problems(make_pairs()[:19]))


@pytest.mark.unit
def test_bad_type_and_inconsistent_labels_fail():
    pairs = make_pairs()
    pairs[0]["expected_type"] = "similar"
    pairs[1].update(expected_type="partial", expected_no_mapping=True)
    found = problems(pairs)
    assert any("GM-01" in p and "expected_type" in p for p in found)
    assert any("GM-02" in p and "must be null" in p for p in found)


@pytest.mark.unit
def test_at_least_one_conflict_pair_is_required():
    pairs = make_pairs()
    pairs[0]["conflict_with"] = None
    assert any("no conflict pair" in p for p in problems(pairs))
    pairs[0]["conflict_with"] = "K-1"  # same as requirement_ref
    assert any("different requirement" in p for p in problems(pairs))
    pairs[0]["conflict_with"] = "K-99"
    assert any("conflict_with" in p and "not in the KB" in p for p in problems(pairs))


@pytest.mark.unit
def test_complete_fails_with_unlabelled_pairs_and_passes_when_labelled():
    assert any("not labelled" in p for p in problems(make_pairs(), complete=True))
    assert problems(make_pairs(labelled=True), complete=True) == []


@pytest.mark.unit
def test_complete_needs_rationale_and_labelled_by_but_no_mapping_is_a_label():
    pairs = make_pairs(labelled=True)
    pairs[0]["rationale"] = " "
    pairs[1]["labelled_by"] = ""
    pairs[2].update(expected_type=None, expected_no_mapping=True)
    found = problems(pairs, complete=True)
    assert any("GM-01" in p and "rationale" in p for p in found)
    assert any("GM-02" in p and "labelled_by" in p for p in found)
    assert not any("GM-03" in p for p in found)


@pytest.mark.unit
def test_show_prints_both_sides_without_labels():
    pair = make_pairs()[0]
    text = gold.format_pair(pair, CLAUSES, CONTROLS)
    assert "Text 1." in text and "our own summary" in text  # K-1 is a summary
    assert "CONFLICT CANDIDATE: K-2" in text
    assert "Control A" in text and "Does A." in text
    assert "expected_type" not in text


@pytest.mark.unit
def test_cli_with_files(tmp_path, capsys, monkeypatch):
    path = tmp_path / "gold.yaml"
    path.write_text(yaml.safe_dump({"pairs": copy.deepcopy(make_pairs())}), encoding="utf-8")
    monkeypatch.setattr(gold, "load_clauses", lambda: CLAUSES)
    monkeypatch.setattr(gold, "load_controls", lambda: CONTROLS)
    assert gold.main(["check", "--file", str(path)]) == 0
    assert gold.main(["check", "--complete", "--file", str(path)]) == 1
    assert gold.main(["show", "GM-01", "--file", str(path)]) == 0
    assert gold.main(["show", "GM-99", "--file", str(path)]) == 2
    assert "20 pairs, 20 unlabelled" in capsys.readouterr().out


@pytest.mark.unit
def test_real_gold_file_is_valid_and_unlabelled_by_the_tool():
    found, _ = gold.check_pairs(gold.load_pairs(), gold.load_clauses(), gold.load_controls())
    assert found == []
