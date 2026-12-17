"""data/standards/nist_800_30.yaml must load through the Clause model and have unique IDs."""

from pathlib import Path

import pytest
import yaml
from grc.kb.models import Clause

YAML_PATH = Path(__file__).resolve().parents[3] / "data" / "standards" / "nist_800_30.yaml"

pytestmark = pytest.mark.unit


@pytest.fixture(scope="module")
def clauses() -> list[Clause]:
    rows = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))
    return [Clause(**row) for row in rows]  # a bad field or a licence-rule break fails here


def test_all_records_load_with_expected_count(clauses):
    assert len(clauses) == 27


def test_ids_are_unique(clauses):
    ids = [c.clause_id for c in clauses]
    assert len(ids) == len(set(ids))


def test_every_record_is_nist_800_30_official_text(clauses):
    assert {c.standard for c in clauses} == {"NIST_SP_800_30_R1"}
    assert {c.text_type for c in clauses} == {"official"}
    assert all(c.clause_id.startswith("NIST30-") for c in clauses)


def test_all_tasks_present(clauses):
    ids = {c.clause_id for c in clauses}
    expected = {f"NIST30-T{n}" for n in ("1-1", "1-2", "1-3", "1-4", "1-5", "2-1", "2-2", "2-3", "2-4", "2-5", "2-6")}
    expected |= {f"NIST30-T{n}" for n in ("3-1", "3-2", "4-1", "4-2")}
    assert expected <= ids


def test_task_titles_are_marked_unverified(clauses):
    tasks = [c for c in clauses if c.clause_id.startswith("NIST30-T")]
    assert len(tasks) == 15
    assert all(c.title_status == "unverified" for c in tasks)
    assert all("our own label" in c.licence_note for c in tasks)
