"""The retrieval test-question file: format, and that every expected clause_id exists."""

from pathlib import Path

import pytest
import yaml
from grc.kb.questions import load_questions, missing_ids
from grc.kb.store import data_dir, load_clauses

pytestmark = pytest.mark.unit

QUESTIONS_FILE = Path(__file__).resolve().parent / "kb_questions.yaml"


def _write(tmp_path, text):
    path = tmp_path / "q.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _row(**changes):
    row = {
        "id": "Q1",
        "language": "en",
        "type": "idea",
        "question": "Q?",
        "expected_standard": "GDPR",
        "expected_ref": "Art. 1",
        "expected_clause_id": ["A-1", "B-2"],
    }
    row.update(changes)
    return {k: v for k, v in row.items() if v is not None}


def test_every_expected_clause_id_exists_in_its_standard():
    questions = load_questions(QUESTIONS_FILE)
    standard_of = {c.clause_id: c.standard for c in load_clauses(data_dir() / "standards")}
    assert missing_ids(questions, set(standard_of)) == []
    for q in questions:
        assert {standard_of[cid] for cid in q.expected_clause_id} == {q.expected_standard}, q.id


def test_the_question_set_has_10_english_and_4_arabic():
    questions = load_questions(QUESTIONS_FILE)
    assert [q.id for q in questions] == [f"Q{n:02d}" for n in range(1, 11)] + [f"A{n:02d}" for n in range(1, 5)]
    assert [q.language for q in questions] == ["en"] * 10 + ["ar"] * 4


def test_good_file_loads(tmp_path):
    rows = [_row(), _row(id="A1", language="ar", question="سؤال؟", expected_clause_id="A-1")]
    questions = load_questions(_write(tmp_path, yaml.safe_dump(rows, allow_unicode=True)))
    assert [q.language for q in questions] == ["en", "ar"]
    assert questions[0].expected_clause_id == ("A-1", "B-2") and questions[1].expected_clause_id == ("A-1",)


def test_missing_ids_are_listed(tmp_path):
    questions = load_questions(_write(tmp_path, yaml.safe_dump([_row(expected_clause_id=["GDPR-Art1", "NOPE-1"])])))
    assert missing_ids(questions, {"GDPR-Art1"}) == ["NOPE-1"]


@pytest.mark.parametrize(
    "rows",
    [
        [_row(expected_clause_id=None)],  # field missing
        [_row(extra="x")],  # unknown field
        [_row(language="fr")],
        [_row(type="other")],
        [_row(expected_standard="GDPR_2")],
        [_row(question=" ")],
        [_row(expected_clause_id=[])],
        [_row(), _row()],  # same id twice
        {"question": "not a list"},
    ],
)
def test_bad_files_are_rejected(tmp_path, rows):
    with pytest.raises(ValueError):
        load_questions(_write(tmp_path, yaml.safe_dump(rows)))
