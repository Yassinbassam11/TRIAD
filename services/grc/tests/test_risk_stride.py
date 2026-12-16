"""Tests for STRIDE proposals (A-05, SRS M10-02): the LLM proposes, a human decides. Uses a fake LLM."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from grc.assets import load_register
from grc.risk.stride import (
    STRIDE,
    THREATS_SCHEMA,
    ReviewError,
    StrideProposal,
    asset_facts,
    propose,
    review,
)

REGISTER = load_register()
DC01 = next(a for a in REGISTER["assets"] if a["asset_id"] == "AST-DC01")


@dataclass
class FakeResult:
    data: dict
    model: str = "fake-model"


class FakeLLM:
    """Records the call and returns a fixed answer, like triad_common.llm.LLMClient.complete_json."""

    def __init__(self, threats: list[dict]):
        self.threats, self.calls = threats, []

    def complete_json(self, **kwargs: Any) -> FakeResult:
        self.calls.append(kwargs)
        return FakeResult({"threats": self.threats})


def threat(category: str, text: str = "Attacker cracks a Kerberos service ticket offline") -> dict:
    return {"stride_category": category, "threat": text, "why_this_asset": "DC01 holds every domain identity"}


@pytest.mark.unit
def test_stride_names_are_the_finding_contract_names():
    assert STRIDE == ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service",
                      "Elevation of Privilege")
    assert THREATS_SCHEMA["properties"]["threats"]["items"]["properties"]["stride_category"]["enum"] == list(STRIDE)


@pytest.mark.unit
def test_llm_sees_register_facts_and_who_needs_the_asset():
    facts = asset_facts(DC01, REGISTER)
    assert facts["needed_by"] == ["AST-LNX-APP01"] and facts["needs"] == ["AST-FW-OPNSENSE"]
    assert facts["data_categories"] == ["identities"]


@pytest.mark.unit
def test_call_uses_schema_local_data_class_and_grc_role():
    llm = FakeLLM([threat("Elevation of Privilege")])
    propose(DC01, REGISTER, llm)
    [call] = llm.calls
    assert (call["schema"], call["data_class"], call["role"]) == (THREATS_SCHEMA, "lab", "grc")
    assert '"asset_id": "AST-DC01"' in call["user"]


@pytest.mark.unit
def test_proposals_start_as_proposed_and_name_the_model():
    [p] = propose(DC01, REGISTER, FakeLLM([threat("Elevation of Privilege")]))
    assert (p.asset_id, p.status, p.proposed_by, p.reviewed_by) == ("AST-DC01", "proposed", "llm:fake-model", None)


@pytest.mark.unit
def test_asset_id_comes_from_the_code_not_the_llm():
    sneaky = threat("Spoofing") | {"asset_id": "AST-SHOP-WEB"}  # the real schema check would refuse this field
    [p] = propose(DC01, REGISTER, FakeLLM([sneaky]))
    assert p.asset_id == "AST-DC01"  # the code sets the asset, whatever the LLM says


@pytest.mark.unit
@pytest.mark.parametrize("item,problem", [
    (threat("Phishing"), "is not one of"),                                  # not a STRIDE category
    (threat("Spoofing") | {"asset_id": "AST-SHOP-WEB"}, "Additional properties"),
    (threat("Spoofing", "short"), "is too short"),
])
def test_schema_rejects_bad_llm_output(item, problem):
    from jsonschema import Draft202012Validator

    errors = [e.message for e in Draft202012Validator(THREATS_SCHEMA).iter_errors({"threats": [item]})]
    assert any(problem in e for e in errors)


@pytest.mark.unit
def test_same_threat_twice_is_kept_once():
    proposals = propose(DC01, REGISTER, FakeLLM([threat("Spoofing"), threat("Spoofing"), threat("Tampering")]))
    assert [p.stride_category for p in proposals] == ["Spoofing", "Tampering"]


@pytest.mark.unit
@pytest.mark.parametrize("accept,status", [(True, "accepted"), (False, "rejected")])
def test_human_review_decides(accept, status):
    [p] = propose(DC01, REGISTER, FakeLLM([threat("Repudiation")]))
    decided = review(p, "ahmed.grc", accept, note="seen in the Kerberoast run")
    assert (decided.status, decided.reviewed_by, decided.review_note) == (status, "ahmed.grc",
                                                                          "seen in the Kerberoast run")
    assert decided.reviewed_at.endswith("Z")
    assert p.status == "proposed"  # the original proposal is never changed


@pytest.mark.unit
def test_review_needs_a_name_and_happens_once():
    p = StrideProposal("AST-DC01", "Spoofing", "x" * 10, "y" * 10, proposed_by="llm:fake")
    with pytest.raises(ReviewError, match="reviewer's name"):
        review(p, "  ", True)
    with pytest.raises(ReviewError, match="already accepted"):
        review(review(p, "ahmed.grc", True), "someone.else", False)
