"""Tests for LLM link proposals and the mapping report (A-04 step 4). A fake model gives fixed answers.

Obligations use real GDPR wording (Regulation (EU) 2016/679, public text), copied from the official PDF.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from grc.assets import load_register
from grc.mapping.controls import load_controls
from grc.mapping.gaps import find_gaps
from grc.mapping.propose import SYSTEM_PROMPT, propose_links
from grc.mapping.report import render

from triad_common.llm import LLMOutputError

REGISTER = load_register()
CONTROLS = load_controls(register=REGISTER)


@dataclass(frozen=True)
class Obl:
    obligation_id: str
    regulation: str
    clause_id: str
    quote: str


OBLIGATIONS = [
    Obl("OBL-GDPR-0001", "GDPR", "Article 32", "the controller and the processor shall implement appropriate "
        "technical and organisational measures to ensure a level of security appropriate to the risk, including "
        "inter alia as appropriate: (a) the pseudonymisation and encryption of personal data;"),
    Obl("OBL-GDPR-0002", "GDPR", "Article 33", "the controller shall without undue delay and, where feasible, not "
        "later than 72 hours after having become aware of it, notify the personal data breach to the supervisory "
        "authority competent in accordance with Article 55"),
    Obl("OBL-GDPR-0003", "GDPR", "Article 17", "The data subject shall have the right to obtain from the controller "
        "the erasure of personal data concerning him or her without undue delay"),
]


def item(cid, relation, rationale, law, ctl):
    return {"control_id": cid, "relation": relation, "rationale": rationale, "obligation_quote": law,
            "control_quote": ctl}


ANSWERS = {
    "OBL-GDPR-0001": {"links": [
        item("CTL-CRY-01", "partially_overlapping", "TLS covers data in transit only, not storage.",
             "the pseudonymisation and encryption of personal data", "All customer and admin traffic uses TLS 1.2"),
        item("CTL-CRY-02", "partially_overlapping", "Card numbers are encrypted at rest, other personal data is not.",
             "encryption of personal data", "Stored card numbers are tokenised or encrypted"),
        item("CTL-LOG-01", "overlapping", "Logging is about security.",                # invented control quote
             "a level of security appropriate", "Logs prove appropriate security")], "no_control_rationale": ""},
    "OBL-GDPR-0002": {"links": [
        item("CTL-INC-02", "equivalent", "The control is this notification duty, with the legal deadline.",
             "not later than 72 hours after having become aware of it",
             "reported to the regulator and, when needed, to the people affected, within the legal deadline")],
        "no_control_rationale": ""},
}


class FakeLLM:
    """Answers by obligation id; OBL-GDPR-0003 fails like a model that never returns valid JSON."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def complete_json(self, **kwargs):
        self.calls.append(kwargs)
        oid = json.loads(kwargs["user"])["obligation"]["id"]
        if oid not in ANSWERS:
            raise LLMOutputError("no valid JSON after 3 attempts", last_raw="{", attempts=3)
        return SimpleNamespace(model="fake", data=ANSWERS[oid])


@pytest.fixture
def run():
    llm = FakeLLM()
    mapping = propose_links(OBLIGATIONS, CONTROLS, llm)
    return llm, mapping, find_gaps(mapping, OBLIGATIONS, CONTROLS, REGISTER)


@pytest.mark.unit
def test_each_obligation_is_one_local_grc_call_with_the_catalog(run):
    llm, _, _ = run
    assert len(llm.calls) == 3
    call = llm.calls[0]
    assert (call["data_class"], call["role"], call["system"]) == ("lab", "grc", SYSTEM_PROMPT)
    sent = json.loads(call["user"])
    assert sent["obligation"]["clause"] == "Article 32" and len(sent["controls"]) == len(CONTROLS)
    link_item = call["schema"]["properties"]["links"]["items"]["properties"]
    assert link_item["control_id"]["enum"] == [c.control_id for c in CONTROLS]   # only real controls allowed


@pytest.mark.unit
def test_model_proposes_and_the_checker_decides(run):
    _, mapping, gaps = run
    assert [(k.obligation_id, k.control_id) for k in mapping.links] == [
        ("OBL-GDPR-0001", "CTL-CRY-01"), ("OBL-GDPR-0001", "CTL-CRY-02"), ("OBL-GDPR-0002", "CTL-INC-02")]
    assert {k.provenance for k in mapping.links} == {"llm"}
    assert [r.proposal.control_id for r in mapping.rejected] == ["CTL-LOG-01"]   # control quote invented
    assert "control_quote is not copied" in mapping.rejected[0].reason
    assert [c.verdict for c in gaps.coverage] == ["partly_met", "partly_met", "not_reviewed"]  # INC-02 is planned


@pytest.mark.unit
def test_no_links_with_a_reason_becomes_framework_specific():
    ANSWERS["OBL-GDPR-0003"] = {"links": [], "no_control_rationale": "No control handles customer erasure requests."}
    try:
        mapping = propose_links(OBLIGATIONS[2:], CONTROLS, FakeLLM())
    finally:
        del ANSWERS["OBL-GDPR-0003"]
    assert [(s.obligation_id, s.provenance) for s in mapping.specific] == [("OBL-GDPR-0003", "llm")]


@pytest.mark.unit
def test_no_links_and_no_reason_is_refused():
    ANSWERS["OBL-GDPR-0003"] = {"links": [], "no_control_rationale": ""}
    try:
        mapping = propose_links(OBLIGATIONS[2:], CONTROLS, FakeLLM())
    finally:
        del ANSWERS["OBL-GDPR-0003"]
    assert mapping.specific == [] and "rationale must be" in mapping.rejected[0].reason


@pytest.mark.unit
def test_failed_model_call_leaves_the_obligation_not_reviewed(run):
    _, mapping, gaps = run
    assert not any(k.obligation_id == "OBL-GDPR-0003" for k in mapping.links + mapping.specific)
    assert gaps.coverage[2].reasons == ("no accepted link yet",)


@pytest.mark.unit
def test_other_errors_are_not_hidden():
    class Broken(FakeLLM):
        def complete_json(self, **kwargs):
            raise KeyError("bug in our code")
    with pytest.raises(KeyError):
        propose_links(OBLIGATIONS[:1], CONTROLS, Broken())


@pytest.mark.unit
def test_report_shows_verdicts_quotes_cross_framework_refusals_and_gaps(run):
    _, mapping, gaps = run
    text = render("GDPR", OBLIGATIONS, mapping, gaps, CONTROLS)
    assert text.startswith("# Mapping report: GDPR")
    assert "Status: **draft**" in text
    assert ("Obligations: 3. met: 0, partly met: 2, not met: 0, not reviewed: 1, not applicable: 0. "
            "Links accepted: 3.") in text
    assert "### OBL-GDPR-0002 (Article 33): partly met" in text
    assert 'Law: "not later than 72 hours after having become aware of it"' in text
    # cross-framework view through the control, without repeating GDPR itself
    assert "Also meets: ISO27001 A.8.24; NIST-SP-800-53 SC-8, SC-13; PCI-DSS 4.2.1\n" in text  # whole line
    assert "- Gap: CTL-INC-02 is planned, not implemented" in text
    assert "- OBL-GDPR-0001 -> CTL-LOG-01: control_quote is not copied" in text
    assert "| AST-ASSIST-LLM | ISO42001 | no control on this asset cites it |" in text
    assert "| CTL-ACC-02 | GDPR, ISO27001, PCI-DSS | EG-PDPL |" in text


@pytest.mark.unit
def test_report_escapes_table_pipes():
    from grc.mapping.report import cell
    assert cell("a | b\n c") == "a \\| b c"
