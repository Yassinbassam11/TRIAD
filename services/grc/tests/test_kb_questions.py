"""The retrieval test-question file: format, and that every expected clause_id exists."""

from pathlib import Path

import pytest
from grc.kb.questions import load_questions, missing_ids
from grc.kb.store import data_dir, load_clauses

pytestmark = pytest.mark.unit

QUESTIONS_FILE = Path(__file__).resolve().parent / "kb_questions.yaml"


def _write(tmp_path, text):
    path = tmp_path / "q.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_every_expected_clause_id_exists():
    questions = load_questions(QUESTIONS_FILE)  # the template is empty until the questions are written
    ids = {c.clause_id for c in load_clauses(data_dir() / "standards")}
    assert missing_ids(questions, ids) == []


def test_good_file_loads(tmp_path):
    path = _write(
        tmp_path,
        "- {question: 'Q one?', language: en, expected: [A-1, B-2]}\n"
        "- {question: 'سؤال؟', language: ar, expected: A-1}\n",
    )
    questions = load_questions(path)
    assert [q.language for q in questions] == ["en", "ar"]
    assert questions[0].expected == ("A-1", "B-2") and questions[1].expected == ("A-1",)


def test_missing_ids_are_listed(tmp_path):
    questions = load_questions(_write(tmp_path, "- {question: 'Q?', language: en, expected: [GDPR-Art1, NOPE-1]}\n"))
    assert missing_ids(questions, {"GDPR-Art1"}) == ["NOPE-1"]


@pytest.mark.parametrize(
    "text",
    [
        "- {question: 'Q?', language: en}\n",  # no expected
        "- {question: 'Q?', language: fr, expected: [A-1]}\n",  # bad language
        "- {question: ' ', language: en, expected: [A-1]}\n",  # empty question
        "- {question: 'Q?', language: en, expected: []}\n",  # nothing expected
        "- {question: 'Q?', language: en, expected: [A-1], extra: 1}\n",  # unknown field
        "question: not a list\n",
    ],
)
def test_bad_files_are_rejected(tmp_path, text):
    with pytest.raises(ValueError):
        load_questions(_write(tmp_path, text))
