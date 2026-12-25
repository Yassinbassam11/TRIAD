"""The committed comparison of the risk methods (A-05) matches the code and the scenarios."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import risk_methods_evidence as evidence  # noqa: E402

pytestmark = pytest.mark.unit
FILE = ROOT / "docs" / "evidence" / "grc" / "2026-12-25_risk-methods_comparison.md"


def test_every_method_is_in_the_table():
    assert set(evidence.TITLES) == set(evidence.METHODS)   # a new plug-in must be added to the comparison


def test_equal_scores_share_a_rank():
    assert evidence.ranks({"a": 9, "b": 20, "c": 9, "d": 4}) == {"a": 2, "b": 1, "c": 2, "d": 4}


def test_the_committed_file_is_not_stale():
    text = FILE.read_text(encoding="utf-8")
    date = text.split("- Date: ")[1].split(";")[0]
    assert text == evidence.render(date, evidence.digest(evidence.default_scenarios_path()))


def test_the_table_uses_the_scores_of_the_plug_ins():
    data = {"impact_areas": ["reputation", "financial", "productivity", "safety_health", "fines_legal"],
            "scenarios": [{"risk_id": "RSK-T-001", "asset_id": "AST-T", "likelihood": 4,
                           "impact": {"reputation": 5, "financial": 1, "productivity": 1, "safety_health": 0,
                                      "fines_legal": 1}}]}
    text = evidence.render("2026-01-01", "x", data)
    assert "| RSK-T-001 | 20 Extreme | 23 Medium | 12 High | 40 High | 4 Very high |" in text
    assert "| RSK-T-001 | 1 | 1 | 1 | 1 | 1 |" in text
