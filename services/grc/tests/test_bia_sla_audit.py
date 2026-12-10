"""Tests for the SLA auditor (A-07, SRS M12-02)."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from grc.bia.sla_audit import NO_RESTORE_TARGET, VAGUE_TERM, audit_sla, check_mttr

SLA_DIR = Path(__file__).resolve().parents[3] / "data" / "horusmart" / "slas"


def load_sla(name: str) -> dict:
    return yaml.safe_load((SLA_DIR / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- vague / unenforceable terms

@pytest.mark.unit
def test_clear_sla_has_no_findings():
    assert audit_sla(load_sla("sla_hosting_clear.yaml")) == []


@pytest.mark.unit
def test_vague_sla_is_flagged():
    findings = audit_sla(load_sla("sla_it_support_vague.yaml"))
    assert [(f.clause_id, f.kind) for f in findings] == [
        ("2.1", VAGUE_TERM),  # reasonable efforts
        ("2.2", VAGUE_TERM),  # as soon as possible
        ("2.3", VAGUE_TERM),  # best effort
        ("-", NO_RESTORE_TARGET),
    ]


@pytest.mark.unit
def test_phrase_match_ignores_case_and_partial_words():
    sla = {
        "sla_id": "SLA-T",
        "restore_minutes": 60,
        "clauses": [
            {"id": "1", "text": "Fixes are made PROMPTLY."},  # flagged: case does not matter
            {"id": "2", "text": "Timelyness is measured monthly."},  # not flagged: 'timely' only inside a longer word
        ],
    }
    assert [f.clause_id for f in audit_sla(sla)] == ["1"]


# ---------------------------------------------------------------- Blue MTTR vs SLA

@pytest.mark.unit
@pytest.mark.parametrize(
    ("mttr_sec", "status"),
    [
        (3600, "met"),  # 60 min
        (7200, "met"),  # 120 min = SLA, still met
        (7260, "breached"),  # 121 min
        (None, "not_recovered"),  # incident.schema.json allows null
    ],
)
def test_mttr_against_sla(mttr_sec, status):
    assert check_mttr(load_sla("sla_hosting_clear.yaml"), mttr_sec).status == status


@pytest.mark.unit
def test_mttr_cannot_be_checked_without_target():
    assert check_mttr(load_sla("sla_it_support_vague.yaml"), 600).status == "no_target"
